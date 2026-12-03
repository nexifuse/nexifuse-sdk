/**
 * Release hardening: signed, verifiable, reproducible build artifacts.
 *
 * A compliance tool must not itself be a supply-chain risk. This gives every shipped
 * artifact a SHA-256 manifest signed with an Ed25519 release key, plus a verifier
 * anyone (a hospital, an auditor) can run with zero trust in us, and a check that two
 * builds of the same source produce byte-identical output.
 *
 * Zero dependencies (Node crypto only).
 *
 *   npm run release:keygen   generate a release signing keypair (private key stays out of git)
 *   npm run release          build, hash every artifact, sign the manifest
 *   npm run release:verify   verify signature + re-hash artifacts (what a customer runs)
 *   npm run release:repro    build twice, prove the output is byte-identical
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { execSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const RELEASE_DIR = path.join(ROOT, 'release');
const KEY_PATH = process.env.NEXIFUSE_RELEASE_KEY ?? path.join(ROOT, '.release-key.pem');
const SUMS = path.join(RELEASE_DIR, 'SHA256SUMS');
const SIG = path.join(RELEASE_DIR, 'SHA256SUMS.sig');
const PUB = path.join(RELEASE_DIR, 'RELEASE-PUBKEY.pem');

/** Everything we actually ship. */
const ARTIFACT_DIRS = ['packages/sdk/dist', 'packages/cli/dist', 'packages/mcp/dist'];

const ok = (s: string) => `\x1b[32m${s}\x1b[0m`;
const bad = (s: string) => `\x1b[31m${s}\x1b[0m`;
const dim = (s: string) => `\x1b[2m${s}\x1b[0m`;

function walk(dir: string, out: string[] = []): string[] {
  if (!fs.existsSync(dir)) return out;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out);
    else out.push(p);
  }
  return out;
}

/** Deterministic manifest: "<sha256>  <repo-relative path>", sorted by path. */
function buildManifest(): string {
  const files: string[] = [];
  for (const d of ARTIFACT_DIRS) files.push(...walk(path.join(ROOT, d)));
  if (files.length === 0) throw new Error('no artifacts found - run `npm run build` first');
  return files
    .map((f) => ({ rel: path.relative(ROOT, f).split(path.sep).join('/'), buf: fs.readFileSync(f) }))
    .sort((a, b) => (a.rel < b.rel ? -1 : 1))
    .map(({ rel, buf }) => `${crypto.createHash('sha256').update(buf).digest('hex')}  ${rel}`)
    .join('\n') + '\n';
}

function keygen() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
  try {
    // 'wx' creates the file only if it does not exist, atomically: a check-then-write could
    // race with another writer and silently replace an existing signing key.
    fs.writeFileSync(KEY_PATH, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(), { mode: 0o600, flag: 'wx' });
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'EEXIST') throw e;
    console.log(bad(`refusing to overwrite existing key at ${path.relative(ROOT, KEY_PATH)}`));
    process.exit(1);
  }
  fs.mkdirSync(RELEASE_DIR, { recursive: true });
  fs.writeFileSync(PUB, publicKey.export({ type: 'spki', format: 'pem' }).toString());
  console.log(ok('release keypair generated'));
  console.log(`  private: ${path.relative(ROOT, KEY_PATH)} ${dim('(gitignored - keep it in a secret store / HSM)')}`);
  console.log(`  public : ${path.relative(ROOT, PUB)} ${dim('(ship this; customers verify against it)')}`);
}

function sign() {
  let keyPem: string;
  try {
    keyPem = fs.readFileSync(KEY_PATH, 'utf8');
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === 'ENOENT') {
      console.log(bad(`no signing key at ${path.relative(ROOT, KEY_PATH)} - run: npm run release:keygen`));
      process.exit(1);
    }
    throw e;
  }
  const privateKey = crypto.createPrivateKey(keyPem);
  const publicPem = crypto.createPublicKey(privateKey).export({ type: 'spki', format: 'pem' }).toString();
  // Customers verify against the committed public key, so a signature from any other key
  // would fail for them. Stop instead of replacing the committed key. To change keys,
  // commit the new public key first (keygen writes it).
  const der = (pem: string) => crypto.createPublicKey(pem).export({ type: 'spki', format: 'der' });
  try {
    const committedPem = fs.readFileSync(PUB, 'utf8');
    if (!der(committedPem).equals(der(publicPem))) {
      console.log(bad(`the signing key does not match ${path.relative(ROOT, PUB)} - wrong key, or commit the new public key first`));
      process.exit(1);
    }
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code !== 'ENOENT') throw e;
  }

  console.log('building…');
  execSync('npm run build --silent', { cwd: ROOT, stdio: 'inherit' });

  const manifest = buildManifest();
  fs.mkdirSync(RELEASE_DIR, { recursive: true });
  fs.writeFileSync(SUMS, manifest);

  const signature = crypto.sign(null, Buffer.from(manifest, 'utf8'), privateKey);
  fs.writeFileSync(SIG, signature.toString('base64') + '\n');
  fs.writeFileSync(PUB, publicPem);

  const n = manifest.trim().split('\n').length;
  console.log(ok(`\nsigned release: ${n} artifacts`));
  console.log(`  ${path.relative(ROOT, SUMS)}  ${dim('sha256 manifest')}`);
  console.log(`  ${path.relative(ROOT, SIG)}  ${dim('Ed25519 signature over the manifest')}`);
  console.log(`  ${path.relative(ROOT, PUB)}  ${dim('public key')}`);
}

function verifyRelease(): number {
  for (const f of [SUMS, SIG, PUB]) {
    if (!fs.existsSync(f)) { console.log(bad(`missing ${path.relative(ROOT, f)} - run: npm run release`)); return 1; }
  }
  const manifest = fs.readFileSync(SUMS, 'utf8');
  const signature = Buffer.from(fs.readFileSync(SIG, 'utf8').trim(), 'base64');
  const publicKey = crypto.createPublicKey(fs.readFileSync(PUB, 'utf8'));

  const sigOk = crypto.verify(null, Buffer.from(manifest, 'utf8'), publicKey, signature);
  console.log(`signature over manifest : ${sigOk ? ok('VALID') : bad('INVALID')}`);
  if (!sigOk) return 1;

  let mismatched = 0, missing = 0, checked = 0;
  for (const line of manifest.trim().split('\n')) {
    const [want, rel] = line.split(/\s+/, 2) as [string, string];
    const abs = path.join(ROOT, rel);
    if (!fs.existsSync(abs)) { console.log(bad(`  MISSING  ${rel}`)); missing++; continue; }
    const got = crypto.createHash('sha256').update(fs.readFileSync(abs)).digest('hex');
    if (got !== want) { console.log(bad(`  MODIFIED ${rel}`)); mismatched++; }
    checked++;
  }
  const clean = mismatched === 0 && missing === 0;
  console.log(`artifacts               : ${clean ? ok(`${checked} verified, none modified`) : bad(`${mismatched} modified, ${missing} missing`)}`);
  console.log(`\n${clean ? ok('RELEASE VERIFIED') : bad('RELEASE VERIFICATION FAILED')}`);
  return clean ? 0 : 1;
}

/** Build twice from the same source; the shipped bytes must be identical. */
function reproducible(): number {
  console.log('build #1…');
  execSync('npm run build --silent', { cwd: ROOT, stdio: 'inherit' });
  const first = buildManifest();
  console.log('build #2…');
  execSync('npm run build --silent', { cwd: ROOT, stdio: 'inherit' });
  const second = buildManifest();

  if (first === second) {
    const n = first.trim().split('\n').length;
    console.log(ok(`\nREPRODUCIBLE: ${n} artifacts byte-identical across two builds`));
    return 0;
  }
  const a = new Map(first.trim().split('\n').map((l) => l.split(/\s+/, 2) as [string, string]).map(([h, f]) => [f, h]));
  for (const line of second.trim().split('\n')) {
    const [h, f] = line.split(/\s+/, 2) as [string, string];
    if (a.get(f) !== h) console.log(bad(`  differs: ${f}`));
  }
  console.log(bad('\nNOT REPRODUCIBLE - builds are not byte-identical'));
  return 1;
}

const cmd = process.argv[2];
switch (cmd) {
  case 'keygen': keygen(); break;
  case 'sign': sign(); break;
  case 'verify': process.exit(verifyRelease()); break;
  case 'repro': process.exit(reproducible()); break;
  default:
    console.log('usage: release.ts <keygen|sign|verify|repro>');
    process.exit(1);
}
