/**
 * NexiFuse Verify — web front door (fifth adapter over the one engine).
 *
 * POST /api/verify   { attestation, grant?, logSegment?, didDocs?, ctx? } -> { verdict, trust, crosscheck }
 * GET  /api/demos    -> the golden conformance cases (name, description, bundle)
 * GET  /             -> the dashboard UI
 *
 * Doctrine: logic is never forked across surfaces. This server imports verify()
 * from @nexifuse/sdk directly; it adds zero verification logic of its own.
 * PHI posture: attestations carry refs/hashes only, so nothing sensitive
 * transits this service by design.
 *
 * Trust: a verdict is only as good as the keys it was checked with. Keys come from a
 * trusted DID registry - NEXIFUSE_TRUSTED_DID_DOCS (a JSON file of DID documents), or
 * the bundled demo registry when that is unset. A request may add documents for DIDs the
 * registry does not know, never replace one it does. `trust` in the response says whether
 * the verdict rests on the registry and the default policy alone, and if not, why not.
 *
 * Limits: VERIFY_RATE_LIMIT verifications per client per minute (default 60, 0 = off).
 * Behind a reverse proxy set TRUST_PROXY_HOPS to the number of proxies, or every client
 * is counted as the proxy.
 */
import http from 'node:http';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  verify, canonicalize, InMemoryDidResolver,
  type DidDocument, type DidResolver, type VerificationContext,
} from '../../packages/sdk/src/index.js';
import { FixedWindowLimiter, clientAddress, clientKey } from './rate-limit.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PORT = Number(process.env.PORT ?? 8787);

const vectorsPath = path.join(__dirname, '..', '..', 'vectors', 'conformance.json');
const bundle = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));
const indexHtml = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');

/** verify()'s own default; a request that widens it relaxes freshness. */
const DEFAULT_SKEW_SECONDS = 60;

export interface VerifyServerConfig {
  /** Trusted DID documents. Omitted: the bundled demo registry, whose keys come from published test seeds. */
  trustedDidDocs?: DidDocument[] | undefined;
  /** POST /api/verify requests per client per window. false turns the limit off. */
  rateLimit?: { limit: number; windowMs: number } | false | undefined;
  /** Reverse proxies in front of this server whose X-Forwarded-For entries are trusted. */
  trustProxyHops?: number | undefined;
  /** Python cross-checks allowed to run at once. Past that the cross-check is skipped, never the verdict. */
  maxCrosschecks?: number | undefined;
  /** The time a configured registry's receipts are checked at, unless the request sets ctx.now. */
  clock?: (() => Date) | undefined;
}

/** A caller error: answered 400 with its message. */
class BadRequest extends Error {}

const json = (res: http.ServerResponse, code: number, body: unknown, headers: Record<string, string> = {}) => {
  const s = JSON.stringify(body);
  res.writeHead(code, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(s), ...headers });
  res.end(s);
};

const readBody = (req: http.IncomingMessage): Promise<string> =>
  new Promise((resolve, reject) => {
    let data = '';
    let size = 0;
    req.on('data', (chunk: Buffer | string) => {
      size += chunk.length;
      if (size > 2_000_000) { reject(new Error('body too large')); req.destroy(); return; }
      data += String(chunk);
    });
    req.on('end', () => { resolve(data); });
    req.on('error', reject);
  });

/** Run the independent Python reference verifier over one bundle. */
const runPythonVerifier = (payload: unknown): Promise<any> =>
  new Promise((resolve, reject) => {
    const proc = spawn('python3', [path.join(__dirname, 'py_verify.py')], {
      stdio: ['pipe', 'pipe', 'pipe'],
    });
    let out = '';
    let err = '';
    const timer = setTimeout(() => { proc.kill(); reject(new Error('python verifier timed out')); }, 5000);
    proc.stdout.on('data', (d: Buffer | string) => { out += String(d); });
    proc.stderr.on('data', (d: Buffer | string) => { err += String(d); });
    proc.on('error', (e) => { clearTimeout(timer); reject(e); });
    proc.on('close', () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(out)); }
      catch { reject(new Error(err.trim() || 'python verifier produced no verdict')); }
    });
    proc.stdin.write(JSON.stringify(payload));
    proc.stdin.end();
  });

const DID = /^did:[a-z0-9]+:[^#?\s]+$/;

/**
 * Check DID documents before any key in them is used. A document may carry only its own
 * keys: a method filed under another DID would let it replace that DID's key by kid.
 */
/** ctx.authorizedReviewers from a request: an array of DIDs, at most 100. */
function parseReviewers(value: unknown): string[] {
  if (!Array.isArray(value) || value.length > 100 || !value.every((d) => typeof d === 'string' && DID.test(d))) {
    throw new BadRequest('ctx.authorizedReviewers must be an array of at most 100 DIDs');
  }
  return value as string[];
}

export function parseDidDocs(value: unknown, from: string): DidDocument[] {
  if (!Array.isArray(value)) throw new BadRequest(`${from}: DID documents must be an array`);
  const seen = new Set<string>();
  return value.map((d: any, i: number) => {
    const at = `${from}[${i}]`;
    // No fragment or query: verify() takes a key's DID as everything before the first
    // '#', so a document named did:x#y would otherwise be able to speak for did:x.
    if (typeof d?.id !== 'string' || !DID.test(d.id)) throw new BadRequest(`${at}: id must be a DID, without fragment or query`);
    if (seen.has(d.id)) throw new BadRequest(`${at}: a second document for ${d.id}`);
    seen.add(d.id);
    if (!Array.isArray(d.verificationMethod) || d.verificationMethod.length === 0) {
      throw new BadRequest(`${at}: verificationMethod must be a non-empty array`);
    }
    for (const [j, vm] of (d.verificationMethod as any[]).entries()) {
      const where = `${at}.verificationMethod[${j}]`;
      if (typeof vm?.id !== 'string' || !vm.id.startsWith(`${d.id}#`) || vm.controller !== d.id) {
        throw new BadRequest(`${where}: must be a key of ${d.id} (id ${d.id}#..., controller ${d.id})`);
      }
      if (typeof vm.publicKeyPem !== 'string' || typeof vm.alg !== 'string') {
        throw new BadRequest(`${where}: publicKeyPem and alg are required`);
      }
      try { crypto.createPublicKey(vm.publicKeyPem); }
      catch { throw new BadRequest(`${where}: publicKeyPem is not a usable public key`); }
    }
    return d as DidDocument;
  });
}

const canonicalOrNull = (v: unknown): string | null => {
  try { return canonicalize(v); } catch { return null; }
};

/** The trusted DID documents from a file: a JSON array, or an object with a didDocs array. */
export function loadDidDocs(file: string): DidDocument[] {
  const raw = JSON.parse(fs.readFileSync(file, 'utf8'));
  const docs = parseDidDocs(Array.isArray(raw) ? raw : raw?.didDocs, file);
  if (docs.length === 0) throw new Error(`${file}: the trusted registry is empty`);
  return docs;
}

/** Server settings from the environment (see the header). Throws on a bad value rather than starting misconfigured. */
export function configFromEnv(env: NodeJS.ProcessEnv = process.env): VerifyServerConfig {
  const perMinute = Number(env.VERIFY_RATE_LIMIT ?? 60);
  const hops = Number(env.TRUST_PROXY_HOPS ?? 0);
  if (!Number.isInteger(perMinute) || perMinute < 0) throw new Error('VERIFY_RATE_LIMIT must be a whole number of requests per minute (0 turns it off)');
  if (!Number.isInteger(hops) || hops < 0) throw new Error('TRUST_PROXY_HOPS must be a whole number of proxies');
  return {
    trustedDidDocs: env.NEXIFUSE_TRUSTED_DID_DOCS ? loadDidDocs(env.NEXIFUSE_TRUSTED_DID_DOCS) : undefined,
    rateLimit: perMinute === 0 ? false : { limit: perMinute, windowMs: 60_000 },
    trustProxyHops: hops,
  };
}

type KeySource = 'registry' | 'request';

export interface Trust {
  /** true when the verdict rests on the trusted registry and the default policy alone. */
  authoritative: boolean;
  registry: 'configured' | 'demo';
  /** every key or DID verify() looked up, and where it came from. */
  keys: { id: string; source: KeySource }[];
  /** why the verdict is not authoritative; empty when it is. */
  reasons: string[];
}

const didOf = (id: string) => (id.includes('#') ? id.slice(0, id.indexOf('#')) : id);

export function createHandler(config: VerifyServerConfig = {}) {
  const registryDocs = config.trustedDidDocs ?? parseDidDocs(bundle.didDocs, 'demo registry');
  const registrySource: Trust['registry'] = config.trustedDidDocs ? 'configured' : 'demo';
  const registry = new Map(registryDocs.map((d) => [d.id, canonicalize(d)]));
  const limiter = config.rateLimit ? new FixedWindowLimiter(config.rateLimit.limit, config.rateLimit.windowMs) : null;
  const trustProxyHops = config.trustProxyHops ?? 0;
  const maxCrosschecks = config.maxCrosschecks ?? 4;
  const clock = config.clock ?? (() => new Date());
  let crosschecksRunning = 0;

  /**
   * The registry plus whatever the request adds, behind a resolver that records each key
   * verify() uses. A request document for a registered DID must match the registry's.
   */
  const resolverFor = (requested: DidDocument[]) => {
    const added: DidDocument[] = [];
    for (const d of requested) {
      const known = registry.get(d.id);
      if (known === undefined) added.push(d);
      else if (canonicalOrNull(d) !== known) {
        throw new BadRequest(`${d.id} is in the trusted registry; a different document for it is refused`);
      }
    }
    const docs = [...registryDocs, ...added];
    const base = InMemoryDidResolver.fromSnapshot(docs);
    const used = new Map<string, KeySource>();
    const note = (id: string) => { used.set(id, registry.has(didOf(id)) ? 'registry' : 'request'); };
    const resolver: DidResolver = {
      resolve: async (did) => { const doc = await base.resolve(did); if (doc) note(did); return doc; },
      resolveKey: async (kid) => { const key = await base.resolveKey(kid); if (key) note(kid); return key; },
    };
    return { docs, resolver, used };
  };

  const trustOf = (used: Map<string, KeySource>, c: any): Trust => {
    const reasons: string[] = [];
    if (registrySource === 'demo') reasons.push('the demo registry is in use: its keys come from published test seeds');
    for (const [id, source] of used) if (source === 'request') reasons.push(`${id} came from the request, not the trusted registry`);
    // ctx.now is not here: it only moves the optional currently-active check.
    if (c?.allowUnsignedGrants) reasons.push('the request allowed unsigned consent grants');
    if (c?.authorizedReviewers != null) reasons.push('the request named the reviewers it trusts to approve');
    if (c?.clockSkewSeconds != null && Number(c.clockSkewSeconds) > DEFAULT_SKEW_SECONDS) {
      reasons.push(`the request widened the clock skew to ${Number(c.clockSkewSeconds)}s`);
    }
    return {
      authoritative: reasons.length === 0,
      registry: registrySource,
      keys: [...used].map(([id, source]) => ({ id, source })),
      reasons,
    };
  };

  return async (req: http.IncomingMessage, res: http.ServerResponse): Promise<void> => {
    try {
      const url = (req.url ?? '/').replace(/^\/verify(?=\/|$)/, '') || '/';

      if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        res.end(indexHtml);
        return;
      }

      if (req.method === 'GET' && url === '/api/demos') {
        json(res, 200, {
          now: bundle.now,
          didDocs: bundle.didDocs,
          cases: bundle.cases.map((c: any) => ({
            name: c.name,
            description: c.description,
            expect: c.expect,
            attestation: c.attestation,
            grant: c.grant ?? null,
            logSegment: c.logSegment ?? null,
            ctx: c.ctx ?? null,
          })),
        });
        return;
      }

      if (req.method === 'POST' && url === '/api/verify') {
        // Counted before the body is read, so a refused client costs almost nothing.
        const retryAfter = limiter?.take(clientKey(clientAddress(req, trustProxyHops))) ?? 0;
        if (retryAfter > 0) {
          json(res, 429, { error: `Too many verifications from this client; retry in ${retryAfter}s.` }, { 'retry-after': String(retryAfter) });
          req.resume();
          return;
        }

        let payload: any;
        try {
          payload = JSON.parse(await readBody(req));
        } catch {
          json(res, 400, { error: 'Body must be valid JSON.' });
          return;
        }

        if (!payload || typeof payload !== 'object') {
          json(res, 400, { error: 'Body must be a JSON object.' });
          return;
        }
        const attestation = payload.attestation ?? payload; // accept a bare attestation too
        if (!attestation || typeof attestation !== 'object') {
          json(res, 400, { error: 'Missing "attestation" object.' });
          return;
        }

        const requested = payload.didDocs == null ? [] : parseDidDocs(payload.didDocs, 'didDocs');
        const { docs, resolver, used } = resolverFor(requested);
        // The demo registry's receipts were issued at the bundle's pinned time; a real
        // registry is checked against this server's clock unless the request says otherwise.
        const now: string = payload.ctx?.now ?? (registrySource === 'demo' ? bundle.now : clock().toISOString());

        const ctx: VerificationContext = {
          didResolver: resolver,
          grant: payload.grant ?? undefined,
          logSegment: payload.logSegment ?? undefined,
          now: new Date(now),
          allowUnsignedGrants: payload.ctx?.allowUnsignedGrants ?? false,
          requireAnchor: payload.ctx?.requireAnchor ?? false,
          clockSkewSeconds: payload.ctx?.clockSkewSeconds ?? DEFAULT_SKEW_SECONDS,
          // Reviewers whose approvals count. Only the request can name them here, so a
          // verdict that relies on them is reported as not authoritative (trustOf).
          ...(payload.ctx?.authorizedReviewers != null
            ? { authorizedReviewers: new Set(parseReviewers(payload.ctx.authorizedReviewers)) }
            : {}),
        };

        const verdict = await verify(attestation, ctx);
        const trust = trustOf(used, payload.ctx);

        // Cross-check against the INDEPENDENT Python reference verifier (shares no code
        // with the TS engine). Agreement is the claim: the verdict is a property of the
        // receipt format, not of our implementation. Never blocks the primary verdict.
        let crosscheck: { engine: string; ok: boolean | null; agrees: boolean | null; error?: string } = {
          engine: 'python-reference',
          ok: null,
          agrees: null,
        };
        if (crosschecksRunning >= maxCrosschecks) {
          crosscheck.error = 'cross-check skipped: the reference verifier is busy';
        } else {
          crosschecksRunning++;
          try {
            const py = await runPythonVerifier({ ...payload, attestation, didDocs: docs, ctx: { ...(payload.ctx ?? {}), now } });
            crosscheck = {
              engine: 'python-reference',
              ok: py.ok ?? null,
              agrees: py.error ? null : py.ok === verdict.ok,
              ...(py.error ? { error: py.error } : {}),
            };
          } catch (e: any) {
            crosscheck.error = e?.message ?? 'python verifier unavailable';
          } finally {
            crosschecksRunning--;
          }
        }

        json(res, 200, { verdict, trust, crosscheck });
        return;
      }

      json(res, 404, { error: 'Not found.' });
    } catch (err: any) {
      if (err instanceof BadRequest) json(res, 400, { error: err.message });
      else json(res, 500, { error: err?.message ?? 'Internal error.' });
    }
  };
}

/**
 * A server bound to nothing yet — the tests drive this directly on an ephemeral port.
 * Run as a program it takes configFromEnv(); the bare default has no rate limit.
 */
export const createVerifyServer = (config: VerifyServerConfig = {}): http.Server => {
  const handler = createHandler(config);
  // The handler is async, so a rejection would otherwise escape unobserved. It already
  // catches internally; this is the belt-and-braces that keeps the socket answered.
  return http.createServer((req, res) => {
    void handler(req, res).catch(() => {
      if (!res.headersSent) json(res, 500, { error: 'Internal error.' });
      else res.end();
    });
  });
};

// Only listen when run as a program, so the handler stays importable under test.
const isMain = process.argv[1] !== undefined && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isMain) {
  createVerifyServer(configFromEnv()).listen(PORT, () => {
    console.log(`NexiFuse Verify listening on http://localhost:${PORT}`);
  });
}
