import { toCore, type Attestation, type Proof } from '../schema/attestation.js';
import type { DidResolver } from '../identity/did.js';
import type { Signer } from '../crypto/signer.js';
import { addDataIntegrityProof, verifyDataIntegrityProof, type DataIntegrityProof } from './data-integrity.js';

/**
 * A NexiFuse receipt as a W3C Verifiable Credential 2.0, secured with an eddsa-jcs-2022
 * Data Integrity proof by the receipt's own actor. Any verifier that implements those two
 * W3C Recommendations can check who issued it and that it is unaltered, with the actor's
 * public key from its DID document; no NexiFuse code needed.
 *
 * It is an export, not a replacement: the native receipt (and its log and anchor proofs)
 * travels inside, in credentialSubject.receipt and evidence, so attestationFromCredential()
 * recovers it for the full consent/policy/log checks of verify().
 *
 * Terms beyond the VC 2.0 context (the "NexiFuseReceipt" type and the receipt fields) are
 * issuer-dependent terms under that context's @vocab.
 */

export const VC_V2_CONTEXT = 'https://www.w3.org/ns/credentials/v2';
/** The credential `type` entry, after "VerifiableCredential", that marks a NexiFuse receipt. */
export const RECEIPT_CREDENTIAL_TYPE = 'NexiFuseReceipt';
/** The `type` of the `evidence` entry that carries the receipt's native `proof`. */
export const RECEIPT_EVIDENCE_TYPE = 'NexiFuseReceiptProof';
const ID_PREFIX = 'urn:nexifuse:attestation:';

/**
 * A receipt as a W3C VC 2.0 credential. `id` is "urn:nexifuse:attestation:" + the receipt id,
 * `issuer` the actor DID, `validFrom`/`validUntil` the receipt's `notBefore`/`expiresAt`,
 * `credentialSubject.receipt` the signed core, and `evidence[0]` the native `proof`. `proof` is
 * absent until `issueReceiptCredential()` adds it.
 */
export interface ReceiptCredential {
  '@context': [typeof VC_V2_CONTEXT];
  id: string;
  type: ['VerifiableCredential', typeof RECEIPT_CREDENTIAL_TYPE];
  issuer: string;
  validFrom: string;
  validUntil: string;
  credentialSubject: { id: string; receipt: Omit<Attestation, 'proof'> };
  evidence: [{ type: [typeof RECEIPT_EVIDENCE_TYPE] } & Proof];
  proof?: DataIntegrityProof;
}

const controllerOf = (vm: string) => (vm.includes('#') ? vm.slice(0, vm.indexOf('#')) : vm);

/** The receipt as an unsigned credential. */
export function toReceiptCredential(att: Attestation): ReceiptCredential {
  return {
    '@context': [VC_V2_CONTEXT],
    id: ID_PREFIX + att.id,
    type: ['VerifiableCredential', RECEIPT_CREDENTIAL_TYPE],
    issuer: att.actor.did,
    validFrom: att.time.notBefore,
    validUntil: att.time.expiresAt,
    credentialSubject: { id: att.subject, receipt: toCore(att) },
    evidence: [{ type: [RECEIPT_EVIDENCE_TYPE], ...att.proof }],
  };
}

/**
 * Issue the receipt as a signed credential. Only the receipt's actor can issue it: the
 * signer's key must belong to att.actor.did, and must be Ed25519 with signBytes.
 */
export async function issueReceiptCredential(
  att: Attestation,
  signer: Signer,
  opts: { created?: string } = {},
): Promise<ReceiptCredential & { proof: DataIntegrityProof }> {
  if (controllerOf(signer.kid) !== att.actor.did) {
    throw new Error(`a receipt credential is issued by the receipt's actor ${att.actor.did}, not ${controllerOf(signer.kid)}`);
  }
  const unsecured = toReceiptCredential(att) as unknown as Record<string, unknown>;
  return (await addDataIntegrityProof(unsecured, signer, opts)) as unknown as ReceiptCredential & { proof: DataIntegrityProof };
}

/**
 * Result of `verifyReceiptCredential()`. On failure `reason` says why; on success `attestation`
 * is the embedded receipt.
 */
export interface CredentialVerification {
  ok: boolean;
  reason?: string | undefined;
  /** the native receipt carried by a verified credential, for verify(). */
  attestation?: Attestation | undefined;
}

/** The native receipt a credential carries (unverified; see verifyReceiptCredential). */
export function attestationFromCredential(vc: ReceiptCredential): Attestation {
  const { type: _type, ...proof } = vc.evidence[0];
  return { ...vc.credentialSubject.receipt, proof };
}

/**
 * Verify a receipt credential: its Data Integrity proof (by a key of the issuer, resolved
 * through `resolver`), and that it says exactly what the embedded receipt says. Returns
 * the receipt on success. Consent, policy and log inclusion are verify()'s job - run it
 * on the returned attestation. Never throws.
 */
export async function verifyReceiptCredential(vc: unknown, resolver: DidResolver): Promise<CredentialVerification> {
  const fail = (reason: string): CredentialVerification => ({ ok: false, reason });
  if (typeof vc !== 'object' || vc === null || Array.isArray(vc)) return fail('not a credential object');
  const c = vc as Partial<ReceiptCredential> & Record<string, unknown>;
  if (!Array.isArray(c['@context']) || c['@context'][0] !== VC_V2_CONTEXT) return fail(`@context must start with ${VC_V2_CONTEXT}`);
  if (!Array.isArray(c.type) || !c.type.includes('VerifiableCredential') || !c.type.includes(RECEIPT_CREDENTIAL_TYPE)) {
    return fail(`type must include VerifiableCredential and ${RECEIPT_CREDENTIAL_TYPE}`);
  }
  const receipt = c.credentialSubject?.receipt;
  const evidence = Array.isArray(c.evidence) ? c.evidence[0] : undefined;
  if (typeof c.issuer !== 'string' || typeof receipt !== 'object' || receipt === null || typeof evidence !== 'object' || evidence === null) {
    return fail('missing issuer, credentialSubject.receipt or evidence');
  }
  if (!Array.isArray(evidence.type) || !evidence.type.includes(RECEIPT_EVIDENCE_TYPE)) {
    return fail(`evidence type must include ${RECEIPT_EVIDENCE_TYPE}`);
  }
  const vm = c.proof?.verificationMethod;
  if (typeof vm !== 'string' || controllerOf(vm) !== c.issuer) return fail(`proof is not by a key of the issuer ${c.issuer}`);

  const proof = await verifyDataIntegrityProof(c, (m) => resolver.resolveKey(m));
  if (!proof.ok) return fail(`proof: ${proof.reason}`);

  // The credential envelope must agree with the receipt it carries.
  const mismatch = [
    c.issuer !== receipt.actor?.did && 'issuer is not the receipt actor',
    c.credentialSubject?.id !== receipt.subject && 'credentialSubject.id is not the receipt subject',
    c.id !== ID_PREFIX + receipt.id && 'id is not the receipt id',
    c.validFrom !== receipt.time?.notBefore && 'validFrom is not the receipt notBefore',
    c.validUntil !== receipt.time?.expiresAt && 'validUntil is not the receipt expiresAt',
  ].filter(Boolean);
  if (mismatch.length) return fail(mismatch.join('; '));
  return { ok: true, attestation: attestationFromCredential(c as ReceiptCredential) };
}
