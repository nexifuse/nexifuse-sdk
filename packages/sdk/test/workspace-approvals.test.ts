/**
 * The CLI and MCP server rebuild the deployment from the workspace on every call, so the
 * workspace itself must carry who may approve and which approvals were already used.
 * Otherwise an approval refused as "already used" in one call would work in the next.
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Workspace } from '../../cli/src/workspace.js';
import { approvalNonceKey } from '../src/index.js';

const REVIEWER = 'did:nxid:2f1ca638-35c5-5fcb-a6b0-9a6102fe4165';
const home = () => fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-ws-'));

test('reviewers listed in the workspace reach the deployment; none are listed by default', async () => {
  const dir = home();
  assert.equal((await new Workspace(dir).hydrate()).dep.authorizedReviewers.size, 0);
  new Workspace(dir).setConfig({ reviewers: [REVIEWER] });
  const { dep } = await new Workspace(dir).hydrate();
  assert.deepEqual([...dep.authorizedReviewers], [REVIEWER]);
});

test('a used approval stays used across workspace instances (separate nxf / MCP calls)', async () => {
  const dir = home();
  const key = approvalNonceKey({ reviewer: REVIEWER, nonce: 'n-1' });
  const first = new Workspace(dir).approvalNonceStore();
  assert.equal(await first.consume(key, '2026-06-01T12:30:03Z'), true);
  const later = new Workspace(dir).approvalNonceStore();
  assert.equal(await later.consume(key, '2026-06-01T12:30:03Z'), false, 'refused in a later call');
  assert.equal(await later.consume(approvalNonceKey({ reviewer: REVIEWER, nonce: 'n-2' }), '2026-06-01T12:30:03Z'), true);
});

test('identities, records, grants and receipts persist across workspace instances', async () => {
  const dir = home();
  const ws = new Workspace(dir);
  const patient = { did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT' as const, kind: 'human' as const, seed: 'ws-p' };
  const agent = { did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT' as const, kind: 'agent' as const, seed: 'ws-a' };
  ws.addIdentity(patient);
  ws.addIdentity(agent);
  ws.addIdentity(agent); // idempotent
  ws.addRecord({ drawId: 5, recordType: 'laboratory', ciphertext: 'ENC(5)' });
  const { dep, byDid } = await ws.hydrate();
  ws.addGrant(await dep.issueGrant({ patient: byDid.get(patient.did)!, grantee: agent.did, drawId: 5, scope: ['Observation'], purpose: ['treatment'] }));

  // a fresh instance (the next nxf call) sees the same state and can act on it
  const next = new Workspace(dir);
  assert.deepEqual(next.identities.map((i) => i.did), [patient.did, agent.did]);
  assert.equal(next.logFile, path.join(dir, 'audit.jsonl'));
  const h = await next.hydrate();
  const { attestation } = await h.dep.clientFor(h.byDid.get(agent.did)!).access({
    subject: patient.did, resource: { drawId: 5, recordType: 'laboratory' }, purpose: 'treatment', scope: { fhir: ['Observation'] },
  });
  next.saveAttestation(attestation);
  assert.deepEqual(new Workspace(dir).listAttestations().map((a) => a.id), [attestation.id]);
  assert.match(next.deriveLogId(), /^hub-/);
});

test('an agent identity never counts as a reviewer, even when listed', async () => {
  const dir = home();
  const ws = new Workspace(dir);
  ws.addIdentity({ did: REVIEWER, role: 'DOCTOR', kind: 'human', seed: 'ws-r' });
  ws.addIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT', kind: 'agent', seed: 'ws-agent' });
  ws.setConfig({ reviewers: [REVIEWER, 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', 'did:nxid:0dde2a6b-1c3e-5d0c-9a35-3b5e0a3f6c21'] });
  const { dep } = await new Workspace(dir).hydrate();
  const allowed = dep.reviewerAuthority as (did: string, obligationId: string) => boolean;
  assert.equal(allowed(REVIEWER, 'obl.human-approval'), true, 'a listed human');
  assert.equal(allowed('did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', 'obl.human-approval'), false, 'a listed agent');
  assert.equal(allowed('did:nxid:0dde2a6b-1c3e-5d0c-9a35-3b5e0a3f6c21', 'obl.human-approval'), false, 'listed but unknown');
});
