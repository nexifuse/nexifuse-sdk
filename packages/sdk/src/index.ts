/**
 * @nexifuse/sdk - the engine. Mint and verify PHI-blind Attestations.
 *
 * Public surface. CLI, MCP, and the Skill are thin adapters over THIS - never
 * fork logic across surfaces (§0).
 */

// Schema (frozen v1)
export * from './schema/attestation.js';

// Crypto primitives
export { canonicalize, canonicalBytes } from './crypto/canonical.js';
export { sha256Hex, sha256Ref, hashRefOf, isHashRef, isCommitmentRef, isBindingRef } from './crypto/hash.js';
export { pairwisePseudonym, keyedCommitment, verifyCommitment } from './crypto/pseudonym.js';
export { ulid, attId, seededRng, type Rng } from './crypto/ulid.js';
export {
  b64url,
  b64urlDecode,
  signCompact,
  verifyCompact,
  decodeCompact,
  rawSignWith,
  algForKey,
  type JwsAlg,
  type JwsHeader,
  type JwsParts,
  type RawSign,
} from './crypto/jws.js';
export {
  type Signer,
  LocalKeySigner,
  RemoteSigner,
  generateEd25519Signer,
  ed25519FromSeed,
} from './crypto/signer.js';
export { assertLocalKeyCustodyAllowed } from './crypto/key-custody.js';

// Identity
export {
  type DidResolver,
  type DidDocument,
  type VerificationMethod,
  InMemoryDidResolver,
} from './identity/did.js';

// Log
export {
  type LogEntry,
  type LogEntryBody,
  GENESIS_PREV,
  computeEntryHash,
  makeEntry,
  linkOk,
  verifyChain,
} from './log/hashchain.js';
export { type LogStore, type AppendInput, MemoryLogStore, FileLogStore } from './log/store.js';

// Consent
export {
  type Grant,
  type GrantStore,
  type ConsentEvent,
  InMemoryGrantStore,
  grantRefFor,
  grantSigningBody,
  signGrant,
  verifyGrantSig,
  grantValidAt,
} from './consent/grant.js';

export {
  type SignedApproval,
  type ApprovalBody,
  type ApprovalCheck,
  type ResolveApprovalsOpts,
  type ReviewerAuthority,
  type ApprovalNonceStore,
  InMemoryApprovalNonceStore,
  approvalNonceKey,
  consumeApprovals,
  signApproval,
  verifyApproval,
  isObligationApproved,
  resolveDischargedObligations,
  approvalSigningBody,
} from './consent/approval.js';

// Policy
export {
  type Policy,
  type PolicyRule,
  type PolicyRequest,
  type PolicyResult,
  type PolicyRegistry,
  type ObligationDef,
  type LintIssue,
  evaluatePolicy,
  DEFAULT_POLICY,
  InMemoryPolicyRegistry,
  lintPolicy,
} from './policy/policy.js';

// Anchor (optional, off the hot path)
export {
  type AnchorPublisher,
  type AnchorReceipt,
  type AnchorVerifier,
  type BatchAnchorResult,
  NoopAnchorPublisher,
  MidnightAnchorPublisher,
  SignedAnchorPublisher,
  SignedAnchorVerifier,
  anchorBatch,
  verifyAnchorStructure,
  decodeInclusion,
} from './anchor/anchor.js';
export { buildMerkle, verifyInclusion, type MerkleProof, type MerkleProofStep, type MerkleTree } from './anchor/merkle.js';

export {
  EVIDENCE_SCHEMA,
  verifyEvidenceBundle,
  sha256OfText,
  type EvidenceBundle,
  type ContractManifest,
  type AnchorEvidence,
  type FileChecksum,
  type BundleVerdict,
  type BundleCheck,
  type BundleVerifyOptions,
} from './evidence/bundle.js';

// Attestation issue / verify
export { issue, type IssueParams } from './attest/issue.js';
export { verify, type Verdict, type Check, type VerificationContext } from './attest/verify.js';

// Client
export { NexiFuse, inputsHashOf, inputsCommitmentOf, verifyInputsCommitment, type NexiFuseConfig, type AccessParams, type AttestParams, type ConsentCheck } from './client/nexifuse.js';
export {
  type RecordHandle,
  type RecordSource,
  type OutboundCall,
  LocalRecordSource,
  TransportRecorder,
} from './client/adapters.js';

// DID envelope encryption (the encryption middleware)
export {
  seal,
  open,
  openWithCommitment,
  upgradeSealed,
  sealedFromLegacyEnvelopes,
  addRecipient,
  removeRecipient,
  recipientsOf,
  isRecipient,
  unwrapKeyWith,
  LocalDecryptor,
  RemoteDecryptor,
  InMemoryEncryptionKeyResolver,
  generateRsaRecipient,
  generateX25519Recipient,
  generateXWingRecipient,
  generateXWingKeyPair,
  SEALED_SCHEMA,
  SEALED_SCHEMA_V1,
  type WrapAlg,
  type RecipientKey,
  type EnvelopeRecipient,
  type SealedRecord,
  type SealedRecordV1,
  type SealedRecordV2,
  type SealOptions,
  type XWingPrivateKey,
  type Decryptor,
  type EncryptionKeyResolver,
} from './crypto/envelope.js';
export { xwingSupported } from './crypto/xwing.js';
export {
  SecureRecordService,
  recordContext,
  type SecureRecordDeps,
  type SealResult,
  type GrantResult,
  type ReadResult,
  type RevokeResult,
} from './client/secure-record.js';

// Local deployment helper (tests / demos / CLI local mode)
export { createLocalDeployment, type LocalDeployment, type RegisteredIdentity } from './deploy/local.js';

// HashiCorp Vault key custody (host sets VAULT_* env; SDK owns transit + sign/unwrap)
export {
  type VaultTransit,
  type DidKeyRecord,
  type DidKeyDirectory,
  type PatientKeyRow,
  type PatientKeyDirectory,
  type VaultClientOptions,
  type VaultKeyAdapters,
  type ProvisionRsaIdentityOpts,
  type ProvisionNativeRsaOpts,
  type ProvisionedRsaIdentity,
  defaultVaultKeyName,
  VaultTransitClient,
  InMemoryDidKeyDirectory,
  VaultDidResolver,
  PatientKeyDidResolver,
  VaultEncryptionKeyResolver,
  PatientKeyEncryptionResolver,
  VaultRsaSigner,
  VaultRsaDecryptor,
  VaultTransitSigner,
  VaultTransitDecryptor,
  type KeyNameSource,
  provisionRsaIdentity,
  provisionNativeRsaIdentity,
  createVaultKeyAdapters,
  createVaultTransitKeyAdapters,
} from './vault/index.js';

// Midnight project endpoints (proof server from project config / Arkhia — never hard-coded)
export {
  type MidnightNetwork,
  type ArkhiaZkPaasNetwork,
  type MidnightEndpoints,
  type ArkhiaZkPaasOptions,
  type ArkhiaBatchProveItem,
  type ResolveMidnightEndpointsInput,
  ARKHIA_SPONSORED_HEADER,
  DEFAULT_ARKHIA_BASE,
  LOCAL_PROOF_SERVER,
  arkhiaNetworkFor,
  arkhiaZkPaasUrl,
  arkhiaProveTxUrl,
  arkhiaProveBatchUrl,
  resolveMidnightEndpoints,
  resolveProofServer,
  proofServerFromEnv,
  parseMidnightNetwork,
} from './midnight/index.js';

// Standard formats: W3C Verifiable Credentials (Data Integrity eddsa-jcs-2022), FHIR R4
export { base58Encode, base58Decode, multibaseEncode, multibaseDecode } from './crypto/base58.js';
export { ed25519DidKey, ed25519PublicKeyMultibase, resolveEd25519DidKey } from './vc/did-key.js';
export {
  addDataIntegrityProof,
  verifyDataIntegrityProof,
  DATA_INTEGRITY_PROOF,
  EDDSA_JCS_2022,
  type DataIntegrityProof,
  type ProofVerification,
  type JsonObject,
} from './vc/data-integrity.js';
export {
  toReceiptCredential,
  issueReceiptCredential,
  verifyReceiptCredential,
  attestationFromCredential,
  VC_V2_CONTEXT,
  RECEIPT_CREDENTIAL_TYPE,
  RECEIPT_EVIDENCE_TYPE,
  type ReceiptCredential,
  type CredentialVerification,
} from './vc/receipt-credential.js';
export {
  toFhirAuditEvent,
  NEXIFUSE_ACTION_SYSTEM,
  NEXIFUSE_DRAW_SYSTEM,
  type FhirAuditEvent,
  type FhirCoding,
  type FhirIdentifier,
} from './fhir/audit-event.js';

// Errors
export { NexiFuseError, ConsentError, PolicyError, ShapeError, ScopeError } from './errors.js';
