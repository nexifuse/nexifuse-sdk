import crypto, { type KeyObject } from 'node:crypto';
import { canonicalBytes } from '../crypto/canonical.js';
import { verifySignature } from '../crypto/jws.js';
import { multibaseDecode, multibaseEncode } from '../crypto/base58.js';
import type { Signer } from '../crypto/signer.js';

/**
 * W3C Data Integrity proofs with the eddsa-jcs-2022 cryptosuite (W3C Recommendation
 * "Data Integrity EdDSA Cryptosuites v1.0", §3.3): Ed25519 over
 * SHA-256(JCS(proof options)) || SHA-256(JCS(document)). JCS is RFC 8785, the same
 * canonicalization NexiFuse receipts use, so no JSON-LD processing is needed. Checked
 * byte-for-byte against the spec's test vector (vectors/vc-di-eddsa-jcs-2022.json).
 */

export const DATA_INTEGRITY_PROOF = 'DataIntegrityProof';
/** The `cryptosuite` name for Ed25519 over JCS-canonicalized JSON, the only one supported. */
export const EDDSA_JCS_2022 = 'eddsa-jcs-2022';

/**
 * An eddsa-jcs-2022 Data Integrity proof. `proofValue` is the 64-byte Ed25519 signature in
 * multibase base58btc ("z…"), `verificationMethod` is the signer's key id, and `created` is an
 * XML Schema dateTime. `proofPurpose` defaults to "assertionMethod" when adding and verifying.
 */
export interface DataIntegrityProof {
  type: typeof DATA_INTEGRITY_PROOF;
  cryptosuite: typeof EDDSA_JCS_2022;
  created?: string;
  verificationMethod: string;
  proofPurpose: string;
  '@context'?: unknown;
  proofValue: string;
}

/** A JSON object: the document a Data Integrity proof is added to or checked on. */
export type JsonObject = Record<string, unknown>;

const DATE_TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/;

function sha256(b: Buffer): Buffer {
  return crypto.createHash('sha256').update(b).digest();
}

/** hashData: SHA-256 of the canonical proof options, then of the canonical document. */
function hashData(document: JsonObject, proofOptions: JsonObject): Buffer {
  return Buffer.concat([sha256(canonicalBytes(proofOptions)), sha256(canonicalBytes(document))]);
}

function withoutProof(doc: JsonObject): JsonObject {
  const { proof: _proof, ...rest } = doc;
  return rest;
}

/**
 * Add an eddsa-jcs-2022 proof. `signer` must be an EdDSA signer with signBytes (the
 * private key never leaves it); its `kid` becomes the proof's verificationMethod.
 */
export async function addDataIntegrityProof(
  unsecured: JsonObject,
  signer: Signer,
  opts: { created?: string; proofPurpose?: string } = {},
): Promise<JsonObject & { proof: DataIntegrityProof }> {
  if (signer.alg !== 'EdDSA') throw new Error(`${EDDSA_JCS_2022} needs an Ed25519 signer, got ${signer.alg}`);
  if (!signer.signBytes) throw new Error(`signer ${signer.kid} cannot produce raw signatures (signBytes)`);
  if ('proof' in unsecured) throw new Error('document is already secured');
  const created = opts.created ?? new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
  if (!DATE_TIME.test(created)) throw new Error(`proof created is not an XML Schema dateTime: ${created}`);
  const options: JsonObject = {
    type: DATA_INTEGRITY_PROOF,
    cryptosuite: EDDSA_JCS_2022,
    created,
    verificationMethod: signer.kid,
    proofPurpose: opts.proofPurpose ?? 'assertionMethod',
    ...(unsecured['@context'] !== undefined ? { '@context': unsecured['@context'] } : {}),
  };
  const signature = await signer.signBytes(hashData(unsecured, options));
  return { ...unsecured, proof: { ...options, proofValue: multibaseEncode(signature) } as unknown as DataIntegrityProof };
}

/**
 * Result of `verifyDataIntegrityProof()`. On failure `reason` says why; on success
 * `verificationMethod` names the key that verified.
 */
export interface ProofVerification {
  ok: boolean;
  reason?: string | undefined;
  verificationMethod?: string | undefined;
}

/**
 * Verify an eddsa-jcs-2022 proof. `resolveKey` maps the proof's verificationMethod to an
 * Ed25519 public key (null if unknown). Never throws: every failure is a reason.
 */
export async function verifyDataIntegrityProof(
  secured: JsonObject,
  resolveKey: (verificationMethod: string) => KeyObject | null | Promise<KeyObject | null>,
  opts: { expectedProofPurpose?: string } = {},
): Promise<ProofVerification> {
  const fail = (reason: string, vm?: string): ProofVerification => ({ ok: false, reason, verificationMethod: vm });
  const proof = secured.proof as JsonObject | undefined;
  if (typeof proof !== 'object' || proof === null || Array.isArray(proof)) return fail('no proof');
  const { proofValue, ...options } = proof;
  const vm = options.verificationMethod;
  if (options.type !== DATA_INTEGRITY_PROOF) return fail(`proof type is not ${DATA_INTEGRITY_PROOF}`);
  if (options.cryptosuite !== EDDSA_JCS_2022) return fail(`cryptosuite is not ${EDDSA_JCS_2022}`);
  if (typeof vm !== 'string') return fail('proof has no verificationMethod');
  const expected = opts.expectedProofPurpose ?? 'assertionMethod';
  if (options.proofPurpose !== expected) return fail(`proofPurpose is ${String(options.proofPurpose)}, expected ${expected}`, vm);
  if (options.created !== undefined && !(typeof options.created === 'string' && DATE_TIME.test(options.created))) {
    return fail('proof created is not an XML Schema dateTime', vm);
  }
  if (typeof proofValue !== 'string') return fail('proof has no proofValue', vm);

  const document = withoutProof(secured);
  // §3.3.2: the document's @context must start with the proof's @context, in order;
  // the proof's context is then what the document is verified under.
  if (options['@context'] !== undefined) {
    const docCtx = [secured['@context']].flat();
    const proofCtx = [options['@context']].flat();
    if (!proofCtx.every((c, i) => JSON.stringify(c) === JSON.stringify(docCtx[i]))) {
      return fail('document @context does not start with the proof @context', vm);
    }
    document['@context'] = options['@context'];
  }

  let signature: Buffer;
  try {
    signature = multibaseDecode(proofValue);
  } catch (e) {
    return fail(`proofValue: ${(e as Error).message}`, vm);
  }
  if (signature.length !== 64) return fail('proofValue is not a 64-byte Ed25519 signature', vm);
  const key = await resolveKey(vm);
  if (!key) return fail(`cannot resolve verification method ${vm}`, vm);
  if (key.asymmetricKeyType !== 'ed25519') return fail(`verification method ${vm} is not an Ed25519 key`, vm);
  let data: Buffer;
  try {
    data = hashData(document, options);
  } catch (e) {
    return fail(`cannot canonicalize: ${(e as Error).message}`, vm);
  }
  return verifySignature('EdDSA', data, key, signature)
    ? { ok: true, verificationMethod: vm }
    : fail('signature does not verify', vm);
}
