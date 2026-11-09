/**
 * Mutation fuzzing of every parser that sees untrusted bytes. fuzz.test.ts generates
 * structured random inputs for canonicalize() and verify(); this file starts from valid
 * inputs, mutates them at random, and asserts the fail-closed property:
 *
 *   - a mutated JWS never verifies (unless the mutation changed nothing)
 *   - a mutated sealed record never opens to anything but the original plaintext
 *   - a mutated key wrap never unwraps
 *   - a mutated attestation never verifies (unless it is byte-identical once canonical)
 *   - canonicalize() round-trips and is idempotent on random JSON
 *   - random junk never makes a parser throw anything but an Error
 *
 * Deterministic: FUZZ_SEED (default 20260925) fixes the run, FUZZ_ITERATIONS (default
 * 200) scales it. A failure message includes the seed and iteration to replay it.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  canonicalize,
  decodeCompact,
  verifyCompact,
  generateEd25519Signer,
  seal,
  open,
  unwrapKeyWith,
  generateRsaRecipient,
  generateX25519Recipient,
  validateShape,
  verify,
  InMemoryDidResolver,
  type Attestation,
  type SealedRecord,
  type VerificationContext,
  type WrapAlg,
} from '../src/index.js';
import { xwingPublicKeyFromPem, xwingPrivateKeyFromPem } from '../src/crypto/xwing.js';

const SEED = Number(process.env.FUZZ_SEED ?? 20260925);
const N = Number(process.env.FUZZ_ITERATIONS ?? 200);

/** mulberry32: small, fast, seedable. */
function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const int = (n: number) => Math.floor(next() * n);
  return { next, int, pick: <T>(xs: readonly T[]): T => xs[int(xs.length)]! };
}
type Rng = ReturnType<typeof rng>;

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const NOISE = [...Array.from(B64URL), '.', '=', '+', '/', ' ', '\n', '!', '"', '\\', 'é', '\u{1F602}', '\u0000'];

/** One random edit of a string: flip, insert, delete, duplicate, or truncate. */
function mutateString(s: string, r: Rng): string {
  const i = r.int(Math.max(s.length, 1));
  switch (r.int(5)) {
    case 0: return s.slice(0, i) + r.pick(NOISE) + s.slice(i + 1);
    case 1: return s.slice(0, i) + r.pick(NOISE) + s.slice(i);
    case 2: return s.slice(0, i) + s.slice(i + 1);
    case 3: return s.slice(0, i) + s.slice(i, i + 1 + r.int(8)) + s.slice(i);
    default: return s.slice(0, i);
  }
}

function randomJson(r: Rng, depth = 0): unknown {
  switch (r.int(depth > 3 ? 4 : 6)) {
    case 0: return null;
    case 1: return r.next() < 0.5;
    case 2: {
      const b = Buffer.alloc(8);
      b.writeUInt32BE(r.int(2 ** 32), 0);
      b.writeUInt32BE(r.int(2 ** 32), 4);
      const d = b.readDoubleBE(0);
      return Number.isFinite(d) ? d : r.int(1e6) - 5e5;
    }
    case 3: return Array.from({ length: r.int(6) }, () => r.pick(NOISE)).join('');
    case 4: return Array.from({ length: r.int(4) }, () => randomJson(r, depth + 1));
    default: {
      const o: Record<string, unknown> = {};
      for (let i = r.int(4); i > 0; i--) o[randomJson(r, 4) as string] = randomJson(r, depth + 1);
      return o;
    }
  }
}

/** Run `n` iterations of a property, reporting the seed and iteration on failure. */
function fuzz(name: string, body: (r: Rng, i: number) => void | Promise<void>) {
  test(`fuzz: ${name}`, async () => {
    const r = rng(SEED ^ crypto.createHash('sha256').update(name).digest().readUInt32BE(0));
    for (let i = 0; i < N; i++) {
      try {
        await body(r, i);
      } catch (e) {
        (e as Error).message = `[FUZZ_SEED=${SEED} iteration ${i}] ${(e as Error).message}`;
        throw e;
      }
    }
  });
}

function assertThrowsError(fn: () => unknown, what: string) {
  try {
    fn();
  } catch (e) {
    assert.ok(e instanceof Error, `${what}: threw a non-Error ${String(e)}`);
    return;
  }
}

// --- JWS ------------------------------------------------------------------------------

const { signer, publicKey } = generateEd25519Signer('did:nxid:3eb5485f-b183-59d9-bc81-81136958c039#key-1');
const JWS = await signer.signPayload(Buffer.from('{"core":"fuzz"}'));

fuzz('a mutated compact JWS never verifies', (r) => {
  const m = mutateString(JWS, r);
  const v = verifyCompact(m, publicKey);
  if (v.ok) assert.equal(m, JWS, `mutated JWS verified: ${m}`);
});

fuzz('decodeCompact on junk throws an Error or decodes', (r) => {
  assertThrowsError(() => decodeCompact(Array.from({ length: r.int(40) }, () => r.pick(NOISE)).join('')), 'decodeCompact');
});

// --- sealed records -------------------------------------------------------------------

const CTX = 'draw:7#did:nxid:f869ddca-0973-5c95-9517-292c7ab97c72';
const rsa = generateRsaRecipient('did:nxid:f869ddca-0973-5c95-9517-292c7ab97c72');
const x = generateX25519Recipient('did:nxid:3eb5485f-b183-59d9-bc81-81136958c039');
const PLAINTEXT = 'glucose 182 mg/dL';
const SEALED = seal(PLAINTEXT, [rsa.recipient, x.recipient], { context: CTX });

function mutateRecord(rec: SealedRecord, r: Rng): SealedRecord {
  const m = structuredClone(rec) as SealedRecord & Record<string, unknown>;
  const env = m.recipients[r.int(m.recipients.length)]!;
  switch (r.int(6)) {
    case 0: m.ciphertext = mutateString(m.ciphertext, r); break;
    case 1: env.wrap = { ...env.wrap, value: mutateString(env.wrap.value, r) }; break;
    case 2: if (m.schema === 'nexifuse.sealed/v2') m.contentCommit = mutateString(m.contentCommit, r); break;
    case 3: env.wrap = { ...env.wrap, alg: r.pick(['RSA-OAEP-256', 'HPKE-X25519-SHA256-A256GCM', 'X25519-HKDF-A256GCM', 'nope'] as WrapAlg[]) }; break;
    case 4: m.ciphertext = seal('other', [rsa.recipient, x.recipient], { context: CTX }).ciphertext; break;
    default: (m as Record<string, unknown>).schema = mutateString(m.schema, r);
  }
  return m;
}

fuzz('a mutated sealed record never opens to anything but the original', async (r) => {
  const m = mutateRecord(SEALED, r);
  for (const d of [rsa.decryptor, x.decryptor]) {
    try {
      const out = await open(m, d, { context: CTX });
      assert.equal(out.toString(), PLAINTEXT, 'opened to different content');
    } catch (e) {
      assert.ok(e instanceof Error, `open threw a non-Error ${String(e)}`);
    }
  }
});

const RSA_KEY = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
const X_KEY = crypto.generateKeyPairSync('x25519').privateKey;

fuzz('random key wraps never unwrap', (r) => {
  const alg = r.pick(['RSA-OAEP-256', 'HPKE-X25519-SHA256-A256GCM', 'X25519-HKDF-A256GCM'] as WrapAlg[]);
  const len = r.pick([0, 1, 16, 48, 79, 80, 81, 91, 92, 256, r.int(400)]);
  const value = crypto.randomBytes(len).toString('base64');
  const priv = alg === 'RSA-OAEP-256' ? RSA_KEY : X_KEY;
  assert.throws(() => unwrapKeyWith({ alg, value }, priv), Error, `${alg} len ${len} unwrapped`);
});

// --- attestations ---------------------------------------------------------------------

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundle = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'conformance.json'), 'utf8'));
const valid = bundle.cases.find((c: { name: string }) => c.name === 'valid-access');
const resolver = InMemoryDidResolver.fromSnapshot(bundle.didDocs);
const ctx: VerificationContext = { didResolver: resolver, grant: valid.grant, logSegment: valid.logSegment, now: new Date(bundle.now) };

function mutateAttestation(att: Attestation, r: Rng): Attestation {
  const m = structuredClone(att) as unknown as Record<string, unknown>;
  // walk to a random object node and change, delete or add one member
  let node: Record<string, unknown> = m;
  for (let d = r.int(3); d > 0; d--) {
    const objs = Object.values(node).filter((v): v is Record<string, unknown> => typeof v === 'object' && v !== null);
    if (objs.length === 0) break;
    node = r.pick(objs);
  }
  const keys = Object.keys(node);
  const k = keys.length ? r.pick(keys) : 'x';
  switch (r.int(4)) {
    case 0: node[k] = randomJson(r); break;
    case 1: Reflect.deleteProperty(node, k); break; // on an array this leaves a hole
    case 2: node[`extra${r.int(9)}`] = randomJson(r); break;
    default: if (typeof node[k] === 'string') node[k] = mutateString(node[k], r); else node[k] = randomJson(r);
  }
  return m as unknown as Attestation;
}

/** JSON paths where two values differ, for a readable failure. */
function diffPaths(a: unknown, b: unknown, at = '$'): string[] {
  if (typeof a !== 'object' || typeof b !== 'object' || a === null || b === null) {
    return JSON.stringify(a) === JSON.stringify(b) ? [] : [`${at}: ${JSON.stringify(b)} -> ${JSON.stringify(a)}`];
  }
  const keys = new Set([...Object.keys(a), ...Object.keys(b)]);
  return [...keys].flatMap((k) => diffPaths((a as Record<string, unknown>)[k], (b as Record<string, unknown>)[k], `${at}.${k}`));
}

fuzz('a mutated attestation never verifies unless it is canonically unchanged', async (r) => {
  const m = mutateAttestation(valid.attestation, r);
  const v = await verify(m, ctx);
  if (v.ok && canonicalize(m) !== canonicalize(valid.attestation)) {
    assert.fail(`mutated attestation verified; changed: ${diffPaths(m, valid.attestation).join('; ')}`);
  }
});

fuzz('validateShape never throws on junk', (r) => {
  const issues = validateShape(randomJson(r));
  assert.ok(Array.isArray(issues));
});

// --- canonicalization and key parsers ---------------------------------------------------

fuzz('canonicalize round-trips random JSON and is idempotent', (r) => {
  const v = randomJson(r);
  const c = canonicalize(v);
  assert.equal(canonicalize(JSON.parse(c)), c);
  assert.deepEqual(JSON.parse(c), JSON.parse(JSON.stringify(v)));
});

fuzz('X-Wing PEM parsers return null on junk, never throw', (r) => {
  const junk = r.next() < 0.5
    ? Array.from({ length: r.int(200) }, () => r.pick(NOISE)).join('')
    : `-----BEGIN ${r.pick(['PUBLIC', 'PRIVATE'])} KEY-----\n${crypto.randomBytes(r.int(1400)).toString('base64')}\n-----END ${r.pick(['PUBLIC', 'PRIVATE'])} KEY-----\n`;
  assert.equal(xwingPublicKeyFromPem(junk), null);
  assert.equal(xwingPrivateKeyFromPem(junk), null);
});
