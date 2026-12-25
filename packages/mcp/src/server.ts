#!/usr/bin/env node
/**
 * NexiFuse MCP server - the agent front door. A minimal, safe toolset exposed over
 * a zero-dependency stdio JSON-RPC transport (MCP newline-delimited framing).
 * It is a THIN adapter over @nexifuse/sdk - never forks engine logic.
 *
 * Local development setup: it runs against the CLI's local workspace (NEXIFUSE_HOME)
 * with the whole stack in-process. A production Hub connection is not implemented.
 *
 * Safety properties for agents:
 *  - request_access returns a record HANDLE + an attestation, never plaintext PHI.
 *  - high-risk actions (write/grant/revoke/break-glass) require a signed approval from
 *    a reviewer listed in the workspace (`nxf reviewers --add`), for that action on that
 *    record, used once - enforced by the engine, not by the model's narration.
 *  - a prompt-injected agent cannot fabricate compliance: an attestation only
 *    verifies if the framework actually mediated consent (see check_consent/verify).
 */
import fs from 'node:fs';
import { pathToFileURL } from 'node:url';
import { Workspace } from '../../cli/src/workspace.js';
import { resolveActingDid } from './identity.js';
import {
  verify,
  type Attestation,
  type PurposeOfUse,
  type ActionVerb,
} from '../../sdk/src/index.js';

interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: number | string | null;
  method: string;
  params?: any;
}

const PROTOCOL_VERSION = '2024-11-05';
const SERVER_INFO = { name: 'nexifuse-mcp', version: '1.0.2' };

interface ToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, any>;
  handler: (args: any) => Promise<any>;
}

function textResult(obj: unknown) {
  return { content: [{ type: 'text', text: typeof obj === 'string' ? obj : JSON.stringify(obj, null, 2) }] };
}

// the acting principal is fixed by authentication (ws.config.identity); a
// caller-supplied `as` cannot select a different identity. See ./identity.ts.
async function pickClient(ws: Workspace, asDid?: string) {
  const { dep, byDid } = await ws.hydrate();
  const { did, overridden } = resolveActingDid(ws.config.identity, asDid);
  if (overridden) {
    process.stderr.write(`nexifuse-mcp: WARNING unsafe caller-identity override in use: acting as ${did}\n`);
  }
  const reg = byDid.get(did);
  if (!reg) throw new Error(`identity ${did} unknown to this Hub`);
  return { dep, client: dep.clientFor(reg) };
}

export function buildTools(homeFactory: () => Workspace): ToolDef[] {
  return [
    {
      name: 'nexifuse.check_consent',
      description:
        'Read-only consent check. Call this BEFORE reasoning over any record. Returns {allowed, reasons}. Never mints anything.',
      inputSchema: {
        type: 'object',
        required: ['subject', 'drawId', 'purpose'],
        properties: {
          subject: { type: 'string', description: 'patient DID' },
          drawId: { type: 'number' },
          purpose: { type: 'string', enum: ['treatment', 'payment', 'operations', 'patient-access', 'research'] },
          scope: { type: 'array', items: { type: 'string' }, description: 'FHIR resource types' },
        },
      },
      handler: async (a) => {
        const ws = homeFactory();
        const { client } = await pickClient(ws, a.as);
        const res = await client.checkConsent({ subject: a.subject, resource: { drawId: a.drawId }, purpose: a.purpose, scope: a.scope });
        return textResult(res);
      },
    },
    {
      name: 'nexifuse.request_access',
      description:
        'Gated access. Returns a record HANDLE (never plaintext PHI) plus a compliance Attestation proving the access was authenticated, consented, minimized, and logged. Fails closed if consent/policy do not permit.',
      inputSchema: {
        type: 'object',
        required: ['subject', 'drawId', 'purpose', 'scope'],
        properties: {
          subject: { type: 'string', minLength: 1, description: 'patient DID' },
          drawId: { type: 'number' },
          recordType: { type: 'string' },
          purpose: { type: 'string', enum: ['treatment', 'payment', 'operations', 'patient-access', 'research'] },
          scope: { type: 'array', items: { type: 'string' } },
          signedApprovals: {
            type: 'array',
            description: 'reviewer-signed approval evidence (required for break-glass / human-review obligations)',
            items: {
              type: 'object',
              required: ['obligationId', 'reviewer', 'subject', 'action', 'drawId', 'evidenceRef', 'approvedAt', 'expiresAt', 'nonce', 'sig'],
              properties: {
                obligationId: { type: 'string' },
                reviewer: { type: 'string' },
                subject: { type: 'string' },
                action: { type: 'string', enum: ['read', 'write', 'grant', 'revoke', 'derive'] },
                drawId: { type: 'number' },
                evidenceRef: { type: 'string' },
                approvedAt: { type: 'string' },
                expiresAt: { type: 'string' },
                nonce: { type: 'string' },
                sig: { type: 'string' },
              },
            },
          },
        },
      },
      handler: async (a) => {
        const ws = homeFactory();
        const { client } = await pickClient(ws, a.as);
        const { record, attestation } = await client.access({
          subject: a.subject,
          resource: { drawId: a.drawId, recordType: a.recordType, fhir: a.scope },
          purpose: a.purpose,
          scope: { fhir: a.scope },
          ...(a.signedApprovals ? { signedApprovals: a.signedApprovals } : {}),
        });
        ws.saveAttestation(attestation);
        // Return a handle, NOT the record bytes. The agent uses the handle with the
        // Hub to read content; the attestation is its proof of compliant access.
        return textResult({
          recordHandle: { drawId: record.drawId, recordType: record.recordType, note: 'content stays on the Hub; use this handle to read it there' },
          attestation,
        });
      },
    },
    {
      name: 'nexifuse.attest_action',
      description:
        'Attest to a derived action (e.g. you summarized labs) WITHOUT revealing inputs. inputsHash binds the claim to the exact inputs, computed locally - never the inputs themselves. Needs a consent grant from the subject covering this draw, purpose and scope; fails closed otherwise. Prefer a keyed commitment "kc:<64 hex>" (inputsCommitmentOf, key held by your operator): a plain "sha256:<64 hex>" lets anyone holding the receipt test guesses of the inputs.',
      inputSchema: {
        type: 'object',
        required: ['action', 'subject', 'drawId', 'purpose', 'scope', 'inputsHash'],
        properties: {
          action: { type: 'string', enum: ['read', 'write', 'grant', 'revoke', 'derive'] },
          drawId: { type: 'number' },
          purpose: { type: 'string', enum: ['treatment', 'payment', 'operations', 'patient-access', 'research'] },
          inputsHash: { type: 'string', pattern: '^(kc|sha256):[0-9a-f]{64}$', description: 'kc:<64 hex> (keyed commitment, preferred) or sha256:<64 hex>' },
          subject: { type: 'string', minLength: 1, description: 'patient DID' },
          scope: { type: 'array', items: { type: 'string' }, description: 'FHIR resource types, within the grant; required, default is deny-all' },
          signedApprovals: {
            type: 'array',
            description: 'reviewer-signed approval evidence for high-risk actions',
            items: {
              type: 'object',
              required: ['obligationId', 'reviewer', 'subject', 'action', 'drawId', 'evidenceRef', 'approvedAt', 'expiresAt', 'nonce', 'sig'],
              properties: {
                obligationId: { type: 'string' },
                reviewer: { type: 'string' },
                subject: { type: 'string' },
                action: { type: 'string', enum: ['read', 'write', 'grant', 'revoke', 'derive'] },
                drawId: { type: 'number' },
                evidenceRef: { type: 'string' },
                approvedAt: { type: 'string' },
                expiresAt: { type: 'string' },
                nonce: { type: 'string' },
                sig: { type: 'string' },
              },
            },
          },
        },
      },
      handler: async (a) => {
        const ws = homeFactory();
        const { client } = await pickClient(ws, a.as);
        const att = await client.attest({
          action: a.action as ActionVerb,
          resource: { drawId: a.drawId },
          purpose: a.purpose as PurposeOfUse,
          inputsHash: a.inputsHash,
          subject: a.subject,
          ...(a.scope ? { scope: { fhir: a.scope } } : { scope: { fhir: [] } }),
          ...(a.signedApprovals ? { signedApprovals: a.signedApprovals } : {}),
        });
        ws.saveAttestation(att);
        return textResult(att);
      },
    },
    {
      name: 'nexifuse.verify',
      description:
        'Verify an Attestation and return a structured verdict {ok, checks[], reasons[]}. Deterministic and offline. This is the open, copyable part - anyone can verify with zero trust in NexiFuse.',
      inputSchema: {
        type: 'object',
        required: ['attestation'],
        properties: { attestation: { type: 'object' } },
      },
      handler: async (a) => {
        const ws = homeFactory();
        const { dep } = await ws.hydrate();
        const verdict = await verify(a.attestation as Attestation, {
          didResolver: dep.resolver,
          grants: dep.grants,
          policies: dep.policies,
          logSegment: await dep.log.all(),
          authorizedReviewers: dep.reviewerAuthority,
          now: new Date(),
        });
        return textResult(verdict);
      },
    },
  ];
}

export async function handleRequest(req: JsonRpcRequest, tools: ToolDef[]): Promise<any> {
  switch (req.method) {
    case 'initialize':
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: { protocolVersion: PROTOCOL_VERSION, capabilities: { tools: {} }, serverInfo: SERVER_INFO },
      };
    case 'notifications/initialized':
    case 'initialized':
      return null; // notification - no response
    case 'ping':
      return { jsonrpc: '2.0', id: req.id, result: {} };
    case 'tools/list':
      return {
        jsonrpc: '2.0',
        id: req.id,
        result: { tools: tools.map((t) => ({ name: t.name, description: t.description, inputSchema: t.inputSchema })) },
      };
    case 'tools/call': {
      const tool = tools.find((t) => t.name === req.params?.name);
      if (!tool) return { jsonrpc: '2.0', id: req.id, error: { code: -32602, message: `unknown tool ${req.params?.name}` } };
      try {
        const result = await tool.handler(req.params?.arguments ?? {});
        return { jsonrpc: '2.0', id: req.id, result };
      } catch (e) {
        // Surface a structured, fail-closed error as tool output (isError) so the agent sees the reason.
        return {
          jsonrpc: '2.0',
          id: req.id,
          result: { content: [{ type: 'text', text: `DENIED: ${(e as Error).message}` }], isError: true },
        };
      }
    }
    default:
      if (req.id === undefined) return null; // unknown notification
      return { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `method not found: ${req.method}` } };
  }
}

function runStdio(): void {
  const tools = buildTools(() => new Workspace());
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buf += String(chunk);
    let nl: number;
    while ((nl = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      let req: JsonRpcRequest;
      try {
        req = JSON.parse(line);
      } catch {
        continue;
      }
      handleRequest(req, tools)
        .then((res) => {
          if (res) process.stdout.write(JSON.stringify(res) + '\n');
        })
        .catch((e) => {
          process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: req.id ?? null, error: { code: -32603, message: String(e) } }) + '\n');
        });
    }
  });
  process.stderr.write('nexifuse-mcp: listening on stdio\n');
}

// Run only when invoked directly (not when imported by tests). An npm bin is a
// symlink, so compare against the resolved path of the script, not argv[1] itself.
const invoked = process.argv[1];
if (invoked && import.meta.url === pathToFileURL(fs.realpathSync(invoked)).href) {
  runStdio();
}
