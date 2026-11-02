/**
 * Minimal CycloneDX SBOM generator (brief §5/§6 supply-chain hygiene). Reads
 * package-lock.json and emits a component list with pinned versions - no external
 * deps. A compliance tool that ships malware is a contradiction; this makes the
 * dependency surface auditable. Run: npm run sbom  ->  sbom.json
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.join(__dirname, '..');
const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));

interface Component {
  type: 'library';
  name: string;
  version: string;
  purl: string;
  scope: 'required' | 'optional';
  licenses?: { expression: string }[];
}

const seen = new Map<string, Component>();
for (const [p, info] of Object.entries<any>(lock.packages ?? {})) {
  if (!p.startsWith('node_modules/')) continue; // skip workspace roots
  const name = p.slice(p.lastIndexOf('node_modules/') + 'node_modules/'.length);
  if (!info?.version) continue;
  const key = `${name}@${info.version}`;
  if (seen.has(key)) continue;
  seen.set(key, {
    type: 'library',
    name,
    version: info.version,
    purl: `pkg:npm/${name.replace(/^@/, '%40')}@${info.version}`, // scoped names: encode the leading @
    scope: info.dev ? 'optional' : 'required',
    // the lockfile records each package's declared SPDX license; absent means undeclared
    ...(typeof info.license === 'string' ? { licenses: [{ expression: info.license }] } : {}),
  });
}

const components = [...seen.values()].sort((a, b) => a.name.localeCompare(b.name));
const runtime = components.filter((c) => c.scope === 'required');

const sbom = {
  bomFormat: 'CycloneDX',
  specVersion: '1.5',
  version: 1,
  metadata: {
    component: { type: 'application', name: lock.name ?? 'nexifuse-sdk-monorepo', version: lock.version ?? '1.0.0' },
    // NOTE: generated deterministically; timestamp intentionally omitted for reproducible builds.
    tools: [{ name: 'nexifuse-sbom', version: '1.0.0' }],
  },
  components,
};

fs.writeFileSync(path.join(root, 'sbom.json'), JSON.stringify(sbom, null, 2) + '\n');
console.log(`Wrote sbom.json - ${components.length} components (${runtime.length} runtime-required, ${components.length - runtime.length} dev-only)`);
if (runtime.length === 0) {
  console.log('Runtime dependency surface: ZERO third-party runtime deps (Node built-ins only). ✓');
} else {
  for (const c of runtime) console.log(`  runtime: ${c.name}@${c.version}`);
}
const undeclared = components.filter((c) => !c.licenses);
if (undeclared.length > 0) console.warn(`  ${undeclared.length} component(s) declare no license: ${undeclared.map((c) => c.name).join(', ')}`);
