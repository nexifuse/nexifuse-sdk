/**
 * Fail a CI job on the findings in SARIF reports (CodeQL, Scorecard, ...).
 *
 * Code scanning shows SARIF results in GitHub, but a private repository needs GitHub Code
 * Security for that. Without it this gate is the enforcement: every result at level
 * "error" or "warning" becomes a job annotation and fails the run; "note" results are
 * listed but do not fail it.
 *
 * A baseline (--baseline <file>) lists reviewed findings by rule id and file, each with the
 * reason it is accepted. Those pass; so that the list cannot go stale, an entry that no
 * longer matches any finding fails the run too.
 *
 * --partial: the reports cover only part of the code. On pull requests CodeQL analyzes
 * just the changed files, so an entry for an unchanged file finds nothing to match. With
 * --partial such entries are only reported; runs on the default branch still fail on them.
 *
 * Usage: node scripts/sarif-gate.mts [--baseline <file>] [--partial] <file-or-dir> [...]
 * (Node >= 23.6 runs it directly; no install or build step needed in a CI job.)
 */
import fs from 'node:fs';
import path from 'node:path';

interface BaselineEntry {
  ruleId: string;
  file: string;
  reason: string;
}

const args = process.argv.slice(2);
const b = args.indexOf('--baseline');
const baselineFile = b >= 0 ? args.splice(b, 2)[1] : undefined;
const baseline: BaselineEntry[] = baselineFile ? JSON.parse(fs.readFileSync(baselineFile, 'utf8')).accepted : [];
const p = args.indexOf('--partial');
const partial = p >= 0;
if (partial) args.splice(p, 1);
const inputs = args;
if (inputs.length === 0) {
  console.error('usage: node scripts/sarif-gate.mts [--baseline <file>] [--partial] <file-or-dir> [...]');
  process.exit(2);
}
const used = new Set<number>();
const acceptedBy = (ruleId: string, uri: string | undefined) => baseline.findIndex((e) => e.ruleId === ruleId && e.file === uri);

const files = inputs.flatMap((p) =>
  fs.statSync(p).isDirectory()
    ? fs.readdirSync(p).filter((f) => f.endsWith('.sarif')).map((f) => path.join(p, f))
    : [p],
);
if (files.length === 0) {
  console.error(`no .sarif files in ${inputs.join(', ')}`);
  process.exit(2);
}

let blocking = 0;
let notes = 0;
let accepted = 0;
// Rule families that were actually run ("js", "py", ...): a baseline entry is only checked for
// staleness against reports from its own family, e.g. one language job of a matrix.
const families = new Set<string>();
const family = (ruleId: string): string => ruleId.split('/')[0] ?? ruleId;
for (const file of files) {
  const sarif = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const run of sarif.runs ?? []) {
    const ruleList: any[] = [run.tool?.driver, ...(run.tool?.extensions ?? [])].flatMap((c: any) => c?.rules ?? []);
    for (const r of ruleList) families.add(family(r.id));
    const rules = new Map(ruleList.map((r) => [r.id, r]));
    for (const result of run.results ?? []) {
      const rule = rules.get(result.ruleId);
      const level = result.level ?? rule?.defaultConfiguration?.level ?? 'warning';
      const loc = result.locations?.[0]?.physicalLocation;
      const where = loc ? `file=${loc.artifactLocation?.uri ?? '?'},line=${loc.region?.startLine ?? 1}` : '';
      const text = `${result.ruleId}: ${result.message?.text ?? ''}`.replace(/\r?\n/g, ' ');
      const known = acceptedBy(result.ruleId, loc?.artifactLocation?.uri);
      if (known >= 0) {
        accepted++;
        used.add(known);
        console.log(`accepted ${where.replace(/^file=/, '')}: ${result.ruleId} (${baseline[known]!.reason})`);
      } else if (level === 'error' || level === 'warning') {
        blocking++;
        console.log(`::${level === 'error' ? 'error' : 'warning'} ${where}::${text}`);
      } else {
        notes++;
        console.log(`note ${where.replace(/^file=/, '')}: ${text}`);
      }
    }
  }
}
const stale = baseline.filter((e, i) => !used.has(i) && families.has(family(e.ruleId)));
for (const e of stale) {
  console.log(partial
    ? `::warning::baseline entry matches no finding in this partial analysis: ${e.ruleId} in ${e.file}`
    : `::error::baseline entry matches no finding (remove it): ${e.ruleId} in ${e.file}`);
}
console.log(`${files.length} SARIF file(s): ${blocking} blocking, ${accepted} accepted by baseline, ${notes} note(s), ${stale.length} stale baseline entr${stale.length === 1 ? 'y' : 'ies'}`);
process.exit(blocking > 0 || (stale.length > 0 && !partial) ? 1 : 0);
