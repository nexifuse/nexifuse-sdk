/**
 * Install the packed packages into an empty project and use them the way a developer
 * would: import the SDK, run the `nxf` selftest, and list the MCP server's tools.
 *
 * This catches what in-repo tests cannot: a file missing from `files`, a broken `exports`
 * map, a bin without its shebang, a dependency only resolvable inside the workspace.
 *
 * Run after `npm run build`:  npm run pack:smoke
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const WORKSPACES = ['packages/sdk', 'packages/cli', 'packages/mcp'];
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'nxf-pack-'));
const run = (cmd: string, args: string[], cwd: string) => execFileSync(cmd, args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'inherit'] });

try {
  const tarballs = WORKSPACES.map((w) => {
    const out = run('npm', ['pack', '--json', '--pack-destination', tmp, '--workspace', w], ROOT);
    const [info] = JSON.parse(out) as { filename: string; files: { path: string }[] }[];
    for (const must of ['LICENSE', 'NOTICE', 'package.json']) {
      if (!info!.files.some((f) => f.path === must)) throw new Error(`${w}: ${must} is not in the package`);
    }
    if (info!.files.some((f) => /\.(ts|mts)$/.test(f.path) && !f.path.endsWith('.d.ts'))) throw new Error(`${w}: TypeScript source leaked into the package`);
    console.log(`  packed   ${info!.filename} (${info!.files.length} files)`);
    return path.join(tmp, info!.filename);
  });

  const app = path.join(tmp, 'app');
  fs.mkdirSync(app);
  fs.writeFileSync(path.join(app, 'package.json'), JSON.stringify({ name: 'nxf-pack-smoke', private: true, type: 'module' }));
  run('npm', ['install', '--no-audit', '--no-fund', ...tarballs], app);
  console.log('  installed into an empty project');

  fs.writeFileSync(path.join(app, 'quickstart.mjs'), `
import { createLocalDeployment } from '@nexifuse/sdk';
const dep = createLocalDeployment();
const patient = dep.registerIdentity({ did: 'did:nxid:f69670ba-8bfa-5275-a22d-dd54f8b0b2d3', role: 'PATIENT', kind: 'human' });
const agent = dep.registerIdentity({ did: 'did:nxid:b46a2bd1-4222-5e55-a5f9-233ce516f131', role: 'AGENT', kind: 'agent' });
dep.putRecord({ drawId: 1, recordType: 'laboratory', ciphertext: 'ENC(synthetic)' });
await dep.issueGrant({ patient, grantee: agent.did, drawId: 1, scope: ['Observation'], purpose: ['treatment'] });
const nxf = dep.clientFor(agent);
const { attestation } = await nxf.access({ subject: patient.did, resource: { drawId: 1, recordType: 'laboratory' }, purpose: 'treatment', scope: { fhir: ['Observation'] } });
const verdict = await nxf.selfVerify(attestation);
if (!verdict.ok) { console.error(verdict); process.exit(1); }
`);
  run('node', ['quickstart.mjs'], app);
  console.log('  SDK quickstart verifies from the installed package');

  run(path.join(app, 'node_modules', '.bin', 'nxf'), ['selftest'], app);
  console.log('  nxf selftest passes from the installed bin');

  const frames = [
    { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'pack-smoke', version: '0' } } },
    { jsonrpc: '2.0', id: 2, method: 'tools/list' },
  ].map((f) => JSON.stringify(f)).join('\n') + '\n';
  const mcp = spawnSync(path.join(app, 'node_modules', '.bin', 'nexifuse-mcp'), [], { cwd: app, input: frames, encoding: 'utf8', timeout: 15000 });
  const listed = mcp.stdout.split('\n').filter(Boolean).map((l) => JSON.parse(l) as { id?: number; result?: { tools?: unknown[] } }).find((m) => m.id === 2);
  const n = listed?.result?.tools?.length ?? 0;
  if (n === 0) throw new Error(`nexifuse-mcp listed no tools\n${mcp.stdout}\n${mcp.stderr}`);
  console.log(`  nexifuse-mcp lists ${n} tools from the installed bin`);

  console.log('\n✓ packed packages install and run in a fresh project\n');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
