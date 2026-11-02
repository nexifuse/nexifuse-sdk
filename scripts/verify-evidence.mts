/**
 * INDEPENDENT third-party verifier for a committed evidence bundle.
 *
 * Run:  npm run verify:evidence
 *       tsx scripts/verify-evidence.mts [bundle.json] [context.json]
 *
 * Trusts nothing from NexiFuse: rebuilds a DID resolver from the bundle's own
 * context, recomputes the Merkle root from the receipt, confirms the signed-notary
 * anchor offline, re-hashes the contract source when the bundle names one, and
 * re-runs verify(). Exit 0 on PASS, 1 on FAIL.
 *
 * Trust: the notary is trusted because its key is in the bundle's own context. That
 * proves the mechanics, not that the issuer is one YOU trust. To check a real
 * issuer, verify against a resolver built from keys you obtained independently.
 *
 * On-chain (Midnight) bundles need an on-chain read-back, which this release does
 * not ship: pass `confirmOnChain` to verifyEvidenceBundle() from your own code.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  InMemoryDidResolver,
  InMemoryGrantStore,
  SignedAnchorVerifier,
  verifyEvidenceBundle,
  type EvidenceBundle,
  type VerificationContext,
} from '../packages/sdk/src/index.js';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');
const bundlePath = process.argv[2] ?? path.join(ROOT, 'evidence', 'demo-bundle.json');
const contextPath = process.argv[3] ?? path.join(ROOT, 'evidence', 'demo-context.json');

const bundle = JSON.parse(fs.readFileSync(bundlePath, 'utf8')) as EvidenceBundle;
const context = JSON.parse(fs.readFileSync(contextPath, 'utf8')) as { didDocs: any[]; grants: any[]; logSegment: any[] };

const resolver = InMemoryDidResolver.fromSnapshot(context.didDocs);
const grants = new InMemoryGrantStore();
for (const g of context.grants ?? []) await grants.grant(g);
const receiptCtx: VerificationContext = {
  didResolver: resolver,
  grants,
  logSegment: context.logSegment,
  now: new Date(bundle.receipt.time.issuedAt),
};

if (bundle.anchor.network !== 'signed-notary') {
  console.error(`✗ anchor network "${bundle.anchor.network}" needs an on-chain read-back, which this script does not include.`);
  console.error('  Call verifyEvidenceBundle() with your own confirmOnChain to verify it.');
  process.exit(1);
}
const anchorVerifier = new SignedAnchorVerifier(resolver);

const readFileSha256 = async (p: string): Promise<string | null> => {
  const full = path.join(ROOT, p);
  if (!fs.existsSync(full)) return null;
  const { createHash } = await import('node:crypto');
  return 'sha256:' + createHash('sha256').update(fs.readFileSync(full)).digest('hex');
};

const v = await verifyEvidenceBundle(bundle, {
  receiptCtx,
  anchorVerifier,
  ...(bundle.contract.compactSource ? { readFileSha256 } : {}),
});

const RESET = '\x1b[0m', GREEN = '\x1b[32m', RED = '\x1b[31m', DIM = '\x1b[2m';
console.log(`\nEvidence bundle: ${bundlePath}`);
console.log(`  commit ${bundle.source.commit}  root ${bundle.merkle.root}`);
console.log(`  network ${bundle.anchor.network}${bundle.contract.address ? `  contract ${bundle.contract.address}` : ''}`);
if (bundle.anchor.txId) console.log(`  tx ${bundle.anchor.txId}${bundle.anchor.blockHeight != null ? `  block ${bundle.anchor.blockHeight}` : ''}`);
console.log('');
for (const c of v.checks) {
  const mark = c.ok ? `${GREEN}PASS${RESET}` : `${RED}FAIL${RESET}`;
  console.log(`  ${mark}  ${c.name}${c.reason ? `  ${DIM}${c.reason}${RESET}` : ''}`);
}
console.log('');
if (v.ok) {
  console.log(`${GREEN}✓ evidence bundle verifies independently - receipt -> root -> notary anchor all check out (demo notary key).${RESET}`);
  process.exit(0);
} else {
  console.log(`${RED}✗ evidence bundle FAILED verification.${RESET}`);
  process.exit(1);
}
