/**
 * Reproducibility gate for the committed evidence bundle.
 *
 * The claim the bundle makes is that a third party can regenerate it from source
 * and get the same evidence. Two fields cannot participate in that comparison,
 * because they describe the ACT of generating rather than the evidence itself and
 * are bound to the commit the bundle is committed IN — a chicken-and-egg the
 * artefact can never satisfy:
 *
 *   source.commit          git rev-parse HEAD at generation time
 *   source.generatedAt     when it was generated
 *
 * Everything else — the receipt, its signature, the Merkle leaf/root/proof, the
 * anchor and its notary signature — MUST match byte for
 * byte. A drift there means the committed artefact no longer corresponds to the
 * code, which is exactly the failure that shipped a bundle whose contract
 * checksum had gone stale.
 */
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FILES = ['evidence/demo-bundle.json', 'evidence/demo-context.json'];

/** Fields whose value is the generation act, not the evidence. */
const VOLATILE = [
  ['source', 'commit'],
  ['source', 'generatedAt'],
];

function strip(v: unknown): unknown {
  const c = JSON.parse(JSON.stringify(v));
  for (const p of VOLATILE) {
    let cur: any = c;
    for (const k of p.slice(0, -1)) cur = cur?.[k];
    // Assigning undefined rather than deleting: the result is JSON.stringify'd, which
    // drops undefined members, so this is equivalent without a dynamic delete.
    if (cur && typeof cur === 'object') cur[p[p.length - 1]!] = undefined;
  }
  return c;
}

const before = new Map(FILES.map((f) => [f, fs.readFileSync(path.join(ROOT, f), 'utf8')]));

// Regenerate in place, then restore whatever was there regardless of outcome.
try {
  execFileSync('npx', ['tsx', path.join(ROOT, 'scripts/gen-evidence.mts')], { cwd: ROOT, stdio: 'pipe' });

  let drifted = 0;
  for (const f of FILES) {
    const now = fs.readFileSync(path.join(ROOT, f), 'utf8');
    const was = before.get(f)!;
    if (now === was) {
      console.log(`  identical            ${f}`);
      continue;
    }
    const a = JSON.stringify(strip(JSON.parse(was)), null, 2);
    const b = JSON.stringify(strip(JSON.parse(now)), null, 2);
    if (a === b) {
      console.log(`  identical (modulo provenance stamp)  ${f}`);
    } else {
      drifted++;
      console.error(`\n  DRIFT                ${f}`);
      const al = a.split('\n');
      const bl = b.split('\n');
      for (let i = 0; i < Math.max(al.length, bl.length); i++) {
        if (al[i] !== bl[i]) {
          console.error(`    committed: ${al[i] ?? '(absent)'}`);
          console.error(`    regenerated: ${bl[i] ?? '(absent)'}`);
          break;
        }
      }
    }
  }

  if (drifted > 0) {
    console.error(
      `\n✗ ${drifted} evidence file(s) do not reproduce from source.\n` +
        '  The committed artefact no longer matches what the code produces.\n' +
        '  Run `npm run gen:evidence` and commit the result.\n',
    );
    process.exit(1);
  }
  console.log('\n✓ evidence reproduces byte-for-byte from source (provenance stamp aside).\n');
} finally {
  for (const [f, content] of before) fs.writeFileSync(path.join(ROOT, f), content);
}
