import crypto, { type KeyObject } from 'node:crypto';
import { assertLocalKeyCustodyAllowed } from './key-custody.js';
import { sealBase, openBase, sealBaseXWing, openBaseXWing, HPKE_ENC_LEN, HPKE_TAG_LEN, HPKE_XWING_ENC_LEN } from './hpke.js';
import {
  xwingGenerateKeyPair,
  xwingPublicKeyFromPem,
  xwingPrivateKeyFromPem,
  xwingPublicKeyToPem,
  xwingPrivateKeyToPem,
} from './xwing.js';
import { x25519 } from './x25519.js';
import { aesGcmSeal, aesGcmOpen, AES_GCM_IV_LEN as GCM_IV_LEN, AES_GCM_TAG_LEN as GCM_TAG_LEN } from './aead.js';

/**
 * DID envelope encryption - the encryption middleware NexiFuse provides.
 *
 * Sensitive data is encrypted ONCE with a random AES-256-GCM content key. That
 * content key is then wrapped separately to each recipient DID's PUBLIC key, so
 * only the holder of that DID's PRIVATE key can recover it. Sharing (grant) =
 * add a recipient envelope; revoke = drop it. This is the envelope-encryption
 * pattern the Hub already uses (RSA-OAEP; encryption.ts), generalized to be
 * DID-native and to support modern X25519 agent keys.
 *
 * Two properties that matter:
 *   - The framework never holds a private key. Unwrapping is delegated to a
 *     `Decryptor` (Vault / enclave / wallet). Public keys do the wrapping.
 *   - The content bytes never appear in an Attestation - only refs/hashes.
 *
 * Payload cipher: AES-256-GCM, 96-bit IV, 128-bit tag. Unbound payloads use the Hub's
 * wire format "iv:authTag:ciphertext" (all base64). A payload sealed with a record
 * `context` is "ctx1:iv:authTag:ciphertext" and authenticates that context as GCM
 * associated data, so a record moved to another draw or patient no longer decrypts.
 * The marker lives in the ciphertext string itself, so it survives any rebuild of the
 * record header (e.g. legacy-sync), and removing it breaks the tag rather than the binding.
 *
 * Key wrapping: RSA-OAEP-256, or HPKE (RFC 9180, HKDF-SHA256, AES-256-GCM) with either
 * DHKEM(X25519) or X-Wing, the ML-KEM-768 + X25519 post-quantum hybrid (needs Node.js >=
 * 24.7). The earlier ad-hoc X25519 wrap is still unwrapped, never produced.
 *
 * Content binding (v2): a record carries `contentCommit`, a keyed commitment to the
 * plaintext (HMAC-SHA256 under a key derived from the content key). v1 carried a bare
 * sha256 of the plaintext, which anyone holding the record or a receipt could test
 * guesses against (a lab flag, a short note). Only a recipient can recompute the
 * commitment, and it still binds each recipient to the same plaintext.
 */

/**
 * How a content key is wrapped. For a RecipientKey it names the key family: either X25519
 * label selects HPKE with X25519; 'HPKE-XWING-SHA256-A256GCM' is an X-Wing (post-quantum
 * hybrid) key. On a stored wrap, 'X25519-HKDF-A256GCM' is the retired format.
 */
export type WrapAlg = 'RSA-OAEP-256' | 'HPKE-X25519-SHA256-A256GCM' | 'HPKE-XWING-SHA256-A256GCM' | 'X25519-HKDF-A256GCM';

/** An X-Wing private key: its 32-byte seed (X-Wing has no node:crypto KeyObject). */
export interface XWingPrivateKey {
  readonly kind: 'x-wing';
  readonly seed: Buffer;
}

function isXWingKey(k: KeyObject | XWingPrivateKey): k is XWingPrivateKey {
  return (k as XWingPrivateKey).kind === 'x-wing';
}
/** The format seal() produces. */
export const SEALED_SCHEMA = 'nexifuse.sealed/v2' as const;
/** Legacy format: still opened and upgradable (upgradeSealed), never produced. */
export const SEALED_SCHEMA_V1 = 'nexifuse.sealed/v1' as const;

/** A recipient's PUBLIC encryption key (RSA or X25519), addressed by DID. */
export interface RecipientKey {
  did: string;
  kid?: string;
  alg: WrapAlg;
  /** SPKI PEM public key. */
  publicKeyPem: string;
}

/**
 * One recipient's envelope in a sealed record: the content key wrapped to that DID's public
 * key under `wrap.alg`, base64 in `wrap.value`.
 */
export interface EnvelopeRecipient {
  did: string;
  kid?: string;
  /** the content key wrapped to this recipient. */
  wrap: { alg: WrapAlg; value: string };
}

interface SealedRecordBase {
  /** payload cipher. */
  alg: 'A256GCM';
  /** "iv:authTag:ciphertext" (base64), AES-256-GCM. */
  ciphertext: string;
  recipients: EnvelopeRecipient[];
}

/** The encrypted record. Store this; it is safe to persist and move around. */
export interface SealedRecordV2 extends SealedRecordBase {
  schema: typeof SEALED_SCHEMA;
  /**
   * "kc:<64 hex>": keyed commitment to the plaintext. Attestations bind to it (no PHI,
   * and not dictionary-attackable without the content key). `open()` always checks it.
   */
  contentCommit: string;
}

/** Legacy record. Opened for compatibility; `upgradeSealed()` converts it to v2. */
export interface SealedRecordV1 extends SealedRecordBase {
  schema: typeof SEALED_SCHEMA_V1;
  /**
   * sha256 ref of the plaintext. Guessable for low-entropy content, which is why v2
   * replaced it. Absent on records migrated from the legacy split format.
   */
  contentHash?: string | undefined;
}

/**
 * A sealed record in either format: `SealedRecordV2`, which `seal()` produces, or the legacy
 * `SealedRecordV1`, which `open()` still reads and `upgradeSealed()` converts. Both hold the
 * AES-256-GCM ciphertext and one wrapped content key per recipient DID; recovering the
 * plaintext needs a recipient's `Decryptor`.
 */
export type SealedRecord = SealedRecordV1 | SealedRecordV2;

// ---- payload cipher (AES-256-GCM, Hub-compatible string form) ----

const BOUND_PAYLOAD = 'ctx1';
const CONTENT_KEY_LEN = 32;

/** Associated data for a context-bound payload. */
function payloadAad(context: string): Buffer {
  return Buffer.from(`nexifuse.sealed payload ${BOUND_PAYLOAD}\x1f${context}`, 'utf8');
}

function assertContext(context: string | undefined): void {
  if (context !== undefined && (typeof context !== 'string' || context.length === 0)) {
    throw new Error('record context must be a non-empty string');
  }
}

function encryptPayload(plaintext: Buffer, keyB64: string, context?: string): string {
  const iv = crypto.randomBytes(GCM_IV_LEN);
  const { ct, tag } = aesGcmSeal(Buffer.from(keyB64, 'base64'), iv, plaintext, context === undefined ? undefined : payloadAad(context));
  const body = `${iv.toString('base64')}:${tag.toString('base64')}:${ct.toString('base64')}`;
  return context === undefined ? body : `${BOUND_PAYLOAD}:${body}`;
}

function decryptPayload(packed: string, keyB64: string, context?: string): Buffer {
  const parts = packed.split(':');
  const bound = parts.length === 4 && parts[0] === BOUND_PAYLOAD;
  if (bound) parts.shift();
  else if (parts.length !== 3) throw new Error('malformed sealed payload');
  const [ivB64, tagB64, dataB64] = parts as [string, string, string];
  const iv = Buffer.from(ivB64, 'base64');
  const tag = Buffer.from(tagB64, 'base64');
  // Pin both lengths: Node verifies a truncated GCM tag unless told the expected size.
  if (iv.length !== GCM_IV_LEN || tag.length !== GCM_TAG_LEN) throw new Error('malformed sealed payload');
  if (bound && context === undefined) {
    throw new Error('record is bound to its record context: pass { context } to open it');
  }
  const key = Buffer.from(keyB64, 'base64');
  if (key.length !== CONTENT_KEY_LEN) throw new Error('cannot decrypt: the content key is not 32 bytes');
  try {
    // GCM tag => tamper-evident
    return aesGcmOpen(key, iv, Buffer.from(dataB64, 'base64'), tag, bound ? payloadAad(context!) : undefined);
  } catch {
    throw new Error(bound ? 'cannot decrypt: wrong record context, or the ciphertext was altered' : 'cannot decrypt: the ciphertext was altered');
  }
}

// ---- key wrapping (per recipient) ----

/** HPKE `info` for content-key wraps: separates these keys from any other HPKE use. */
const WRAP_INFO = Buffer.from('nexifuse.sealed key-wrap', 'utf8');
const HPKE_WRAP_LEN = HPKE_ENC_LEN + CONTENT_KEY_LEN + HPKE_TAG_LEN;
const HPKE_XWING_WRAP_LEN = HPKE_XWING_ENC_LEN + CONTENT_KEY_LEN + HPKE_TAG_LEN;

function wrapKey(contentKey: Buffer, r: RecipientKey): { alg: WrapAlg; value: string } {
  if (r.alg === 'RSA-OAEP-256') {
    const enc = crypto.publicEncrypt(
      { key: r.publicKeyPem, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      contentKey,
    );
    return { alg: 'RSA-OAEP-256', value: enc.toString('base64') };
  }
  if (r.alg === 'HPKE-X25519-SHA256-A256GCM' || r.alg === 'X25519-HKDF-A256GCM') {
    // value = enc (32) || HPKE ciphertext of the content key (32 + 16-byte tag)
    const { enc, ct } = sealBase(crypto.createPublicKey(r.publicKeyPem), WRAP_INFO, Buffer.alloc(0), contentKey);
    return { alg: 'HPKE-X25519-SHA256-A256GCM', value: Buffer.concat([enc, ct]).toString('base64') };
  }
  if (r.alg === 'HPKE-XWING-SHA256-A256GCM') {
    const pk = xwingPublicKeyFromPem(r.publicKeyPem);
    if (!pk) throw new Error(`recipient ${r.did} is labelled X-Wing but its key is not an X-Wing public key`);
    // value = enc (1120) || HPKE ciphertext of the content key (32 + 16-byte tag)
    const { enc, ct } = sealBaseXWing(pk, WRAP_INFO, Buffer.alloc(0), contentKey);
    return { alg: 'HPKE-XWING-SHA256-A256GCM', value: Buffer.concat([enc, ct]).toString('base64') };
  }
  throw new Error(`unsupported recipient key alg: ${String(r.alg)}`);
}

/** Retired ad-hoc X25519 wrap (ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM). Unwrap only. */
function unwrapLegacyX25519(buf: Buffer, privateKey: KeyObject): Buffer {
  const ephLen = buf[0] ?? 0;
  if (buf.length !== 1 + ephLen + GCM_IV_LEN + GCM_TAG_LEN + CONTENT_KEY_LEN) throw new Error('malformed X25519 key wrap');
  let off = 1;
  const ephPubDer = buf.subarray(off, off + ephLen); off += ephLen;
  const iv = buf.subarray(off, off + GCM_IV_LEN); off += GCM_IV_LEN;
  const tag = buf.subarray(off, off + GCM_TAG_LEN); off += GCM_TAG_LEN;
  const wrapped = buf.subarray(off);
  const ephPub = crypto.createPublicKey({ key: ephPubDer, format: 'der', type: 'spki' });
  const shared = x25519(privateKey, ephPub);
  const kek = Buffer.from(crypto.hkdfSync('sha256', shared, Buffer.alloc(0), Buffer.from('nexifuse/x25519-kek'), 32));
  return aesGcmOpen(kek, iv, wrapped, tag);
}

/** Unwrap with a private key held in-process (used by LocalDecryptor and Vault custody). */
export function unwrapKeyWith(wrap: { alg: WrapAlg; value: string }, privateKey: KeyObject | XWingPrivateKey): Buffer {
  const buf = Buffer.from(wrap.value, 'base64');
  if (isXWingKey(privateKey) !== (wrap.alg === 'HPKE-XWING-SHA256-A256GCM')) {
    throw new Error(`cannot unwrap a ${wrap.alg} envelope with ${isXWingKey(privateKey) ? 'an X-Wing' : 'a classical'} private key`);
  }
  if (isXWingKey(privateKey)) {
    if (buf.length !== HPKE_XWING_WRAP_LEN) throw new Error('malformed X-Wing key wrap');
    return openBaseXWing(buf.subarray(0, HPKE_XWING_ENC_LEN), privateKey.seed, WRAP_INFO, Buffer.alloc(0), buf.subarray(HPKE_XWING_ENC_LEN));
  }
  switch (wrap.alg) {
    case 'RSA-OAEP-256':
      return crypto.privateDecrypt(
        { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        buf,
      );
    case 'HPKE-X25519-SHA256-A256GCM':
      if (buf.length !== HPKE_WRAP_LEN) throw new Error('malformed HPKE key wrap');
      return openBase(buf.subarray(0, HPKE_ENC_LEN), privateKey, WRAP_INFO, Buffer.alloc(0), buf.subarray(HPKE_ENC_LEN));
    case 'X25519-HKDF-A256GCM':
      return unwrapLegacyX25519(buf, privateKey);
    default:
      throw new Error(`unsupported key wrap alg: ${wrap.alg}`);
  }
}

// ---- Decryptor seam (private key never touches the framework) ----

/**
 * Unwraps content keys for one recipient DID, so the private key stays with the implementation.
 * `open()` and `addRecipient()` pick the envelope whose DID equals `did` and pass its `wrap` to
 * `unwrap`, which returns the raw content key. `LocalDecryptor` holds the key in-process (dev
 * and tests); `RemoteDecryptor` hands the wrap to an external custodian.
 */
export interface Decryptor {
  readonly did: string;
  unwrap(wrap: { alg: WrapAlg; value: string }): Promise<Buffer>;
}

/** DEV/TEST: holds a private key in-process. Production uses Vault/enclave. */
export class LocalDecryptor implements Decryptor {
  readonly did: string;
  readonly #key: KeyObject | XWingPrivateKey;
  /** `privateKeyPem`: PKCS#8 PEM (RSA, X25519, or X-Wing), or a node:crypto KeyObject. */
  constructor(did: string, privateKeyPem: string | KeyObject) {
    assertLocalKeyCustodyAllowed('LocalDecryptor');
    this.did = did;
    if (typeof privateKeyPem !== 'string') {
      this.#key = privateKeyPem;
    } else {
      // node:crypto cannot parse the X-Wing OID, so recognise that PKCS#8 form first.
      const seed = xwingPrivateKeyFromPem(privateKeyPem);
      this.#key = seed ? { kind: 'x-wing', seed } : crypto.createPrivateKey(privateKeyPem);
    }
  }
  async unwrap(wrap: { alg: WrapAlg; value: string }): Promise<Buffer> {
    return unwrapKeyWith(wrap, this.#key);
  }
}

/**
 * Vault-backed decryptor: the wrapped content key is sent to Vault transit
 * "decrypt" and the private key never leaves Vault. Mirrors Signer/RemoteSigner.
 */
export class RemoteDecryptor implements Decryptor {
  readonly did: string;
  readonly #transport: (wrap: { alg: WrapAlg; value: string }, did: string) => Promise<Buffer>;
  constructor(did: string, transport: (wrap: { alg: WrapAlg; value: string }, did: string) => Promise<Buffer>) {
    this.did = did;
    this.#transport = transport;
  }
  async unwrap(wrap: { alg: WrapAlg; value: string }): Promise<Buffer> {
    return this.#transport(wrap, this.did);
  }
}

// ---- content binding ----

function contentHashOf(plaintext: Buffer): string {
  return 'sha256:' + crypto.createHash('sha256').update(plaintext).digest('hex');
}

const COMMIT_INFO = Buffer.from('nexifuse.sealed/v2 content-commit', 'utf8');
const COMMITMENT_REF = /^kc:[0-9a-f]{64}$/;

/**
 * "kc:" + HMAC-SHA256(HKDF-SHA256(contentKey, info=COMMIT_INFO), plaintext).
 *
 * Keyed by the content key, so only a recipient can recompute it: a receipt holder
 * cannot confirm a guessed plaintext. It commits to key AND plaintext, so a sender
 * cannot hand two recipients different keys that open to different contents (AES-GCM
 * alone is not key-committing). Distinct records of the same plaintext get unrelated
 * commitments, so receipts do not link them.
 */
function contentCommitmentOf(plaintext: Buffer, contentKey: Buffer): string {
  const commitKey = Buffer.from(crypto.hkdfSync('sha256', contentKey, Buffer.alloc(0), COMMIT_INFO, 32));
  return 'kc:' + crypto.createHmac('sha256', commitKey).update(plaintext).digest('hex');
}

function sameRef(a: string, b: string): boolean {
  const x = Buffer.from(a, 'utf8');
  const y = Buffer.from(b, 'utf8');
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

// ---- the public envelope API ----

/** Options for seal/open. */
export interface SealOptions {
  /**
   * Which record this is, e.g. "draw:42#did:nxid:8366c7ba-3621-5d76-b008-a5d5307c7aff". Authenticated as
   * GCM associated data: the record then opens only under the same context, so it
   * cannot be moved to another draw or patient. Omit for a Hub-format unbound payload.
   */
  context?: string | undefined;
}

/** Encrypt `data` to one or more recipient DIDs. */
export function seal(data: Buffer | string, recipients: RecipientKey[], opts: SealOptions = {}): SealedRecordV2 {
  if (recipients.length === 0) throw new Error('seal requires at least one recipient (deny-all by default)');
  assertContext(opts.context);
  const plaintext = typeof data === 'string' ? Buffer.from(data, 'utf8') : data;
  const contentKey = crypto.randomBytes(CONTENT_KEY_LEN);
  const keyB64 = contentKey.toString('base64');
  return {
    schema: SEALED_SCHEMA,
    alg: 'A256GCM',
    ciphertext: encryptPayload(plaintext, keyB64, opts.context),
    recipients: recipients.map((r) => ({ did: r.did, ...(r.kid ? { kid: r.kid } : {}), wrap: wrapKey(contentKey, r) })),
    contentCommit: contentCommitmentOf(plaintext, contentKey),
  };
}

/**
 * Decrypt and return the plaintext together with its content commitment. Fails closed
 * on an unknown schema, a non-recipient, a bad auth tag, or a commitment/hash mismatch.
 * For a v1 record the commitment is computed here, so callers can bind receipts to it
 * instead of the record's guessable sha256.
 */
export async function openWithCommitment(
  sealed: SealedRecord,
  decryptor: Decryptor,
  opts: SealOptions = {},
): Promise<{ plaintext: Buffer; contentCommit: string }> {
  const schema: string = sealed.schema;
  if (schema !== SEALED_SCHEMA && schema !== SEALED_SCHEMA_V1) {
    throw new Error(`unsupported sealed record schema: ${schema}`);
  }
  if (sealed.schema === SEALED_SCHEMA && !(typeof sealed.contentCommit === 'string' && COMMITMENT_REF.test(sealed.contentCommit))) {
    throw new Error('sealed/v2 record has no valid contentCommit');
  }
  const env = sealed.recipients.find((r) => r.did === decryptor.did);
  if (!env) throw new Error(`did ${decryptor.did} is not a recipient of this record`);
  assertContext(opts.context);
  const contentKey = await decryptor.unwrap(env.wrap);
  // An unbound (older or Hub-format) payload ignores the context; a bound one requires it.
  const plaintext = decryptPayload(sealed.ciphertext, contentKey.toString('base64'), opts.context);
  const contentCommit = contentCommitmentOf(plaintext, contentKey);
  if (sealed.schema === SEALED_SCHEMA) {
    if (!sameRef(contentCommit, sealed.contentCommit)) {
      throw new Error('content commitment mismatch (record altered, or recipients hold different keys)');
    }
  } else if (sealed.contentHash && contentHashOf(plaintext) !== sealed.contentHash) {
    // v1: the GCM tag guarantees integrity; contentHash is an extra check when present.
    throw new Error('content hash mismatch (record altered)');
  }
  return { plaintext, contentCommit };
}

/** Decrypt a sealed record with a recipient DID's decryptor. Fail-closed if not a recipient. */
export async function open(sealed: SealedRecord, decryptor: Decryptor, opts: SealOptions = {}): Promise<Buffer> {
  return (await openWithCommitment(sealed, decryptor, opts)).plaintext;
}

/**
 * Upgrade a v1 record to v2: same ciphertext and recipients, no re-encryption. The
 * guessable plaintext sha256 is dropped and replaced by the keyed commitment. Needs
 * any current recipient's decryptor. A v2 record is returned unchanged.
 */
export async function upgradeSealed(sealed: SealedRecord, opener: Decryptor, opts: SealOptions = {}): Promise<SealedRecordV2> {
  if (sealed.schema === SEALED_SCHEMA) return sealed;
  const { contentCommit } = await openWithCommitment(sealed, opener, opts);
  return {
    schema: SEALED_SCHEMA,
    alg: sealed.alg,
    ciphertext: sealed.ciphertext,
    recipients: sealed.recipients,
    contentCommit,
  };
}

/**
 * Migrate a record from the legacy split layout into a SealedRecord.
 *
 * The Hub's `encryption.ts` stores the AES-256-GCM ciphertext ("iv:authTag:ciphertext")
 * and an `envelopes: [{ did, envelope }]` array separately (each envelope is the content
 * key RSA-OAEP-wrapped to that DID). This bundles them into one v1 SealedRecord with no
 * re-encryption and no access to the plaintext. `open()` on the result works exactly as
 * for a natively sealed record; `upgradeSealed()` then converts it to v2.
 */
export function sealedFromLegacyEnvelopes(input: {
  /** the encrypted record, "iv:authTag:ciphertext" (base64) - the Hub's encryptData form. */
  encryptedData: string;
  /** the Hub's envelopes array; each envelope is base64 RSA-OAEP-256 of the content key. */
  envelopes: { did: string; envelope: string; kid?: string }[];
}): SealedRecordV1 {
  if (input.envelopes.length === 0) throw new Error('cannot migrate a record with no envelopes');
  return {
    schema: SEALED_SCHEMA_V1,
    alg: 'A256GCM',
    ciphertext: input.encryptedData,
    recipients: input.envelopes.map((e) => ({
      did: e.did,
      ...(e.kid ? { kid: e.kid } : {}),
      wrap: { alg: 'RSA-OAEP-256', value: e.envelope },
    })),
    // No content binding: the plaintext is unavailable at migration time. A read derives
    // the commitment, and upgradeSealed() stores it once a recipient opens the record.
  };
}

/**
 * GRANT: add a new recipient by re-wrapping the content key to their public key.
 * Requires an existing recipient's `opener` to recover the content key (the
 * grantor); the plaintext is never touched.
 */
export async function addRecipient<T extends SealedRecord>(sealed: T, opener: Decryptor, newRecipient: RecipientKey): Promise<T> {
  const grantorEnv = sealed.recipients.find((r) => r.did === opener.did);
  if (!grantorEnv) throw new Error(`grantor ${opener.did} is not a recipient and cannot share access`);
  const contentKey = await opener.unwrap(grantorEnv.wrap);
  const already = sealed.recipients.filter((r) => r.did !== newRecipient.did);
  return {
    ...sealed,
    recipients: [...already, { did: newRecipient.did, ...(newRecipient.kid ? { kid: newRecipient.kid } : {}), wrap: wrapKey(contentKey, newRecipient) }],
  };
}

/** REVOKE: drop a recipient's envelope. Future reads by that DID fail-closed. */
export function removeRecipient<T extends SealedRecord>(sealed: T, did: string): T {
  return { ...sealed, recipients: sealed.recipients.filter((r) => r.did !== did) };
}

/** The DIDs that hold an envelope in `sealed`. */
export function recipientsOf(sealed: SealedRecord): string[] {
  return sealed.recipients.map((r) => r.did);
}

/** Whether `did` has an envelope in `sealed`. Checks presence only, not that it unwraps. */
export function isRecipient(sealed: SealedRecord, did: string): boolean {
  return sealed.recipients.some((r) => r.did === did);
}

// ---- dev key generation (tests / demos) ----

/**
 * Generates an RSA-2048 key pair for `did`: an `RSA-OAEP-256` `RecipientKey` (SPKI PEM) to seal
 * to, and a `LocalDecryptor` holding the private key in-process. Dev and test use only: the
 * `LocalDecryptor` throws under `NODE_ENV=production` unless `NEXIFUSE_ALLOW_LOCAL_KEYS=1`.
 */
export function generateRsaRecipient(did: string): { recipient: RecipientKey; decryptor: LocalDecryptor } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return {
    recipient: { did, alg: 'RSA-OAEP-256', publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() },
    decryptor: new LocalDecryptor(did, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
  };
}

/**
 * Generates an X25519 key pair for `did`: an `HPKE-X25519-SHA256-A256GCM` `RecipientKey` (SPKI
 * PEM) to seal to, and a `LocalDecryptor` holding the private key in-process. Dev and test use
 * only: the `LocalDecryptor` throws under `NODE_ENV=production` unless
 * `NEXIFUSE_ALLOW_LOCAL_KEYS=1`.
 */
export function generateX25519Recipient(did: string): { recipient: RecipientKey; decryptor: LocalDecryptor } {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('x25519');
  return {
    recipient: { did, alg: 'HPKE-X25519-SHA256-A256GCM', publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString() },
    decryptor: new LocalDecryptor(did, privateKey.export({ type: 'pkcs8', format: 'pem' }).toString()),
  };
}

/**
 * A post-quantum hybrid (X-Wing: ML-KEM-768 + X25519) key pair as PEMs: SPKI / PKCS#8 under
 * the X-Wing OID. Store the private PEM like any other key (Vault, enclave). Needs Node.js
 * >= 24.7 (see xwingSupported()).
 */
export function generateXWingKeyPair(): { publicKeyPem: string; privateKeyPem: string } {
  const { publicKey, secretKey } = xwingGenerateKeyPair();
  return { publicKeyPem: xwingPublicKeyToPem(publicKey), privateKeyPem: xwingPrivateKeyToPem(secretKey) };
}

/**
 * Generates an X-Wing key pair for `did`: an `HPKE-XWING-SHA256-A256GCM` `RecipientKey` to seal
 * to, and a `LocalDecryptor` holding the private key in-process. Dev and test use only: the
 * `LocalDecryptor` throws under `NODE_ENV=production` unless `NEXIFUSE_ALLOW_LOCAL_KEYS=1`.
 * Throws on runtimes without X-Wing support (see `xwingSupported()`).
 */
export function generateXWingRecipient(did: string): { recipient: RecipientKey; decryptor: LocalDecryptor } {
  const { publicKeyPem, privateKeyPem } = generateXWingKeyPair();
  return {
    recipient: { did, alg: 'HPKE-XWING-SHA256-A256GCM', publicKeyPem },
    decryptor: new LocalDecryptor(did, privateKeyPem),
  };
}

/** did -> encryption public key(s). In Core this reads the Patient/User key records. */
export interface EncryptionKeyResolver {
  encKeyFor(did: string): Promise<RecipientKey | null>;
}

/** An `EncryptionKeyResolver` over a map of registered recipient keys, one per DID (the last registered wins). */
export class InMemoryEncryptionKeyResolver implements EncryptionKeyResolver {
  #keys = new Map<string, RecipientKey>();
  register(r: RecipientKey): void {
    this.#keys.set(r.did, r);
  }
  async encKeyFor(did: string): Promise<RecipientKey | null> {
    return this.#keys.get(did) ?? null;
  }
}
