import crypto, { type KeyObject } from 'node:crypto';

/**
 * Compact JWS over a raw payload (RFC 7515). We support EdDSA (Ed25519) and
 * RS256 (the existing system uses RSA keypairs; see keyCrypto.ts / Vault custody).
 *
 * The signing input is the standard `base64url(header) + "." + base64url(payload)`.
 * The actual private-key operation is delegated to a `sign` callback so the SDK
 * never holds key material (tenet §5: keys never touch the framework).
 */

export type JwsAlg = 'EdDSA' | 'RS256';

/**
 * The JOSE header of a compact JWS. `decodeCompact()` requires string `alg` and `kid`;
 * `verifyCompact()` takes the algorithm from the resolved key and rejects a mismatched `alg`.
 */
export interface JwsHeader {
  alg: JwsAlg;
  /** verification key id - e.g. "did:nxid:8467e0ce-1041-5f72-8f26-fa865fcbc3e6#key-1". */
  kid: string;
  typ?: string;
}

/** base64url without padding (RFC 4648 §5). */
export function b64url(buf: Buffer | Uint8Array): string {
  return Buffer.from(buf).toString('base64url');
}
/**
 * Decodes base64url without validating it: Node skips characters outside the alphabet instead of
 * throwing. `decodeCompact()` checks JWS segments strictly.
 */
export function b64urlDecode(s: string): Buffer {
  return Buffer.from(s, 'base64url');
}

/** Low-level signer over already-assembled signing-input bytes. */
export type RawSign = (signingInput: Buffer) => Buffer | Promise<Buffer>;

/**
 * Builds a compact JWS `header.payload.signature`: `sign` receives the ASCII signing input
 * (base64url of the JSON header, ".", base64url of `payload`) and returns the raw signature.
 */
export async function signCompact(
  payload: Buffer,
  header: JwsHeader,
  sign: RawSign,
): Promise<string> {
  const h = b64url(Buffer.from(JSON.stringify(header), 'utf8'));
  const p = b64url(payload);
  const signingInput = Buffer.from(`${h}.${p}`, 'ascii');
  const sig = await sign(signingInput);
  return `${h}.${p}.${b64url(sig)}`;
}

/** A decoded compact JWS: the parsed header, the payload and signature bytes, and the signing input. */
export interface JwsParts {
  header: JwsHeader;
  payload: Buffer;
  signature: Buffer;
  signingInput: Buffer;
}

/**
 * The ONLY algorithm each key type may be used with (RFC 8725 §3.1: never let the
 * token pick its own algorithm). Node's one-shot `crypto.verify(null, ...)` happily
 * validates an RSA PKCS#1-v1.5 signature — so an `alg: "EdDSA"` header presented
 * with an RSA key verifies unless we pin the algorithm to the resolved key. The
 * header is inside the signing input, so this is defence in depth rather than a
 * forgery fix, but algorithm agility that the attacker steers is never acceptable.
 */
const ALG_FOR_KEY_TYPE: Readonly<Record<string, JwsAlg>> = Object.freeze({
  ed25519: 'EdDSA',
  rsa: 'RS256',
});

/** The algorithm a resolved public key is allowed to verify, or null if unsupported. */
export function algForKey(publicKey: KeyObject): JwsAlg | null {
  const t = publicKey.asymmetricKeyType;
  return (t && ALG_FOR_KEY_TYPE[t]) ?? null;
}

/** A decoded JOSE header is untrusted input: it must be an object with string alg/kid. */
function parseHeader(raw: Buffer): JwsHeader {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw.toString('utf8'));
  } catch {
    throw new Error('JWS header is not valid JSON');
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('JWS header is not a JSON object');
  }
  const h = parsed as Record<string, unknown>;
  if (typeof h.alg !== 'string') throw new Error('JWS header is missing a string "alg"');
  if (typeof h.kid !== 'string') throw new Error('JWS header is missing a string "kid"');
  return h as unknown as JwsHeader;
}

const B64URL_SEGMENT = /^[A-Za-z0-9_-]*$/;

/**
 * Decode one JWS segment, accepting only canonical base64url. Node's decoder silently
 * skips foreign characters and ignores stray trailing bits, so without this check one
 * signature has many valid spellings (found by the fuzz suite).
 */
function strictSegment(seg: string, what: string): Buffer {
  if (!B64URL_SEGMENT.test(seg)) throw new Error(`malformed compact JWS: ${what} is not base64url`);
  const bytes = Buffer.from(seg, 'base64url');
  if (bytes.toString('base64url') !== seg) throw new Error(`malformed compact JWS: ${what} is not canonical base64url`);
  return bytes;
}

/**
 * Splits and decodes a compact JWS without verifying the signature. Throws unless it has three
 * canonical base64url segments, a non-empty header and signature, and a JSON object header with
 * string `alg` and `kid`.
 */
export function decodeCompact(jws: string): JwsParts {
  if (typeof jws !== 'string') throw new Error('malformed compact JWS');
  const segs = jws.split('.');
  if (segs.length !== 3) throw new Error('malformed compact JWS');
  const [h, p, s] = segs as [string, string, string];
  if (h === '' || s === '') throw new Error('malformed compact JWS: empty header or signature');
  return {
    header: parseHeader(strictSegment(h, 'header')),
    payload: strictSegment(p, 'payload'),
    signature: strictSegment(s, 'signature'),
    signingInput: Buffer.from(`${h}.${p}`, 'ascii'),
  };
}

/**
 * Native verify against a resolved public key. Returns boolean (never throws on bad sig).
 *
 * The algorithm is taken from the KEY, not from the token: a header whose `alg`
 * disagrees with the resolved key type is rejected outright.
 */
export function verifyCompact(jws: string, publicKey: KeyObject): { ok: boolean; parts?: JwsParts | undefined; reason?: string | undefined } {
  let parts: JwsParts;
  try {
    parts = decodeCompact(jws);
  } catch (e) {
    return { ok: false, reason: `decode: ${(e as Error).message}` };
  }
  const expected = algForKey(publicKey);
  if (!expected) {
    return { ok: false, parts, reason: `unsupported key type ${publicKey.asymmetricKeyType ?? 'unknown'}` };
  }
  if (parts.header.alg !== expected) {
    return {
      ok: false,
      parts,
      reason: `alg mismatch: header says ${parts.header.alg} but the resolved key requires ${expected}`,
    };
  }
  const ok = verifySignature(expected, parts.signingInput, publicKey, parts.signature);
  return { ok, parts, reason: ok ? undefined : 'signature mismatch' };
}

/**
 * The one signature check every verifier in the SDK uses (JWS, Data Integrity): `alg`
 * over raw bytes, and only with a key of the matching type. Never throws. Checked
 * against RFC 8032, RFC 7515 A.2, RFC 8037 A.4 and every Wycheproof Ed25519 case,
 * including the malleable (s >= L) and non-canonical signatures it must refuse.
 */
export function verifySignature(alg: JwsAlg, data: Buffer, publicKey: KeyObject, signature: Buffer): boolean {
  if (algForKey(publicKey) !== alg) return false;
  try {
    return alg === 'EdDSA'
      ? crypto.verify(null, data, publicKey, signature)
      : crypto.verify('sha256', data, publicKey, signature);
  } catch {
    return false;
  }
}

/** Native raw-sign helpers for the local/dev signer. */
export function rawSignWith(privateKey: KeyObject, alg: JwsAlg): RawSign {
  return (input: Buffer) => {
    if (alg === 'EdDSA') return crypto.sign(null, input, privateKey);
    return crypto.sign('sha256', input, privateKey);
  };
}
