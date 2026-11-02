/**
 * Generate a committed, reproducible evidence bundle.
 *
 * Produces under evidence/:
 *   demo-bundle.json   EvidenceBundle (receipt, Merkle root+proof, signed-notary anchor)
 *   demo-context.json  offline verification context (DID docs, grant, log segment)
 *
 * The anchor is a signed notary: it verifies with no network, no chain and no wallet.
 * The notary key is a fixed DEMO key (see scripts/lib/build-demo-evidence.mts), so the
 * bundle proves the verification mechanics, not that any real issuer is trusted.
 * Third parties then:
 *   npm run verify:evidence
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { execSync } from 'node:child_process';
import { sealNotaryDemo, buildEvidenceBundle } from './lib/build-demo-evidence.mts';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const EVID = path.join(ROOT, 'evidence');
fs.mkdirSync(EVID, { recursive: true });

let commit = 'unknown';
try { commit = execSync('git rev-parse HEAD', { cwd: ROOT }).toString().trim(); } catch { /* not a repo */ }

const parts = await sealNotaryDemo();

const bundle = buildEvidenceBundle({
  commit,
  network: 'signed-notary',
  receipt: parts.receipt,
  leaf: parts.leaf,
  root: parts.root,
  proof: parts.proof,
  inclusion: parts.inclusion,
  txId: parts.txRef,
});

fs.writeFileSync(path.join(EVID, 'demo-bundle.json'), JSON.stringify(bundle, null, 2));
fs.writeFileSync(path.join(EVID, 'demo-context.json'), JSON.stringify(parts.context, null, 2));

console.log('wrote evidence/demo-bundle.json, demo-context.json');
console.log('  commit        ', commit);
console.log('  merkle root   ', parts.root);
console.log('  verify with   npm run verify:evidence');
