import type { ActionVerb, Attestation, PurposeOfUse } from '../schema/attestation.js';

/**
 * A receipt as a FHIR R4 AuditEvent (http://hl7.org/fhir/R4/auditevent.html), so an EHR,
 * SIEM or audit repository that already stores FHIR audit records can hold NexiFuse
 * receipts next to them. R4 because that is what Epic, Cerner and Athena expose.
 *
 * Like the receipt, it carries identifiers and hashes only - never record content. The
 * AuditEvent is NOT itself signed; it points back to the signed receipt by id and log
 * entry hash, which is what an auditor verifies.
 *
 * Coding: event type DICOM 110110 "Patient Record" (the IHE ATNA event for patient record
 * access and change), action C/R/U/E, purposeOfEvent from HL7 v3 ActReason, with ETREAT
 * added for break-glass.
 */

const DCM = 'http://dicom.nema.org/resources/ontology/DCM';
const ACT_REASON = 'http://terminology.hl7.org/CodeSystem/v3-ActReason';
const ENTITY_TYPE = 'http://terminology.hl7.org/CodeSystem/audit-entity-type';
const OBJECT_ROLE = 'http://terminology.hl7.org/CodeSystem/object-role';
const SOURCE_TYPE = 'http://terminology.hl7.org/CodeSystem/security-source-type';
const URI = 'urn:ietf:rfc:3986';
/** Code system for the receipt's action verb (e.g. `read`) in `FhirAuditEvent.subtype`. */
export const NEXIFUSE_ACTION_SYSTEM = 'urn:nexifuse:action';
/** Identifier system for a record's `drawId` in the record entity of a `FhirAuditEvent`. */
export const NEXIFUSE_DRAW_SYSTEM = 'urn:nexifuse:draw';

const ACTION: Record<ActionVerb, 'C' | 'R' | 'U' | 'E'> = {
  read: 'R',
  write: 'C',
  grant: 'U', // consent changes update who may access the record
  revoke: 'U',
  derive: 'E',
};

const PURPOSE: Record<PurposeOfUse, { code: string; display: string }> = {
  treatment: { code: 'TREAT', display: 'treatment' },
  payment: { code: 'HPAYMT', display: 'healthcare payment' },
  operations: { code: 'HOPERAT', display: 'healthcare operations' },
  research: { code: 'HRESCH', display: 'healthcare research' },
  'patient-access': { code: 'PATRQT', display: 'patient requested' },
};

/** A FHIR R4 Coding: a code from a code system, with its display text when there is one. */
export interface FhirCoding {
  system: string;
  code: string;
  display?: string;
}
/** A FHIR R4 Identifier: a value in the namespace `system` (a URI). */
export interface FhirIdentifier {
  system: string;
  value: string;
}

/**
 * The FHIR R4 AuditEvent elements `toFhirAuditEvent` emits. `entity` lists the patient, the record
 * (by `drawId`) and the receipt, which is named by id with its log `entryHash` and `logId` in
 * `detail`. The AuditEvent is not signed; an auditor verifies the receipt it points to.
 */
export interface FhirAuditEvent {
  resourceType: 'AuditEvent';
  type: FhirCoding;
  subtype: FhirCoding[];
  action: 'C' | 'R' | 'U' | 'E';
  recorded: string;
  outcome: '0';
  purposeOfEvent: { coding: FhirCoding[] }[];
  agent: {
    type?: { text: string };
    role?: { text: string }[];
    who: { identifier: FhirIdentifier };
    requestor: boolean;
    policy?: string[];
  }[];
  source: { site: string; observer: { identifier: { value: string }; display: string }; type: FhirCoding[] };
  entity: {
    what: { identifier: FhirIdentifier };
    type: FhirCoding;
    role: FhirCoding;
    description?: string;
    detail?: { type: string; valueString: string }[];
  }[];
}

const receiptUri = (att: Attestation) => `urn:nexifuse:attestation:${att.id}`;

/**
 * Maps a receipt to a FHIR R4 AuditEvent. It does not verify `att`; `outcome` is always "0"
 * because only permitted actions are receipted.
 */
export function toFhirAuditEvent(att: Attestation): FhirAuditEvent {
  const purposes = [{ system: ACT_REASON, ...PURPOSE[att.purpose] }];
  if (att.consent.method === 'break-glass') purposes.push({ system: ACT_REASON, code: 'ETREAT', display: 'Emergency Treatment' });

  const agents: FhirAuditEvent['agent'] = [
    {
      type: { text: att.actor.kind },
      role: [{ text: att.actor.role }],
      who: { identifier: { system: URI, value: att.actor.did } },
      requestor: true,
      policy: [`urn:nexifuse:policy:${att.policy.id}@${att.policy.version}`],
    },
  ];
  if (att.actor.onBehalfOf) {
    agents.push({ type: { text: 'principal' }, who: { identifier: { system: URI, value: att.actor.onBehalfOf } }, requestor: false });
  }

  const receiptDetail = [
    { type: 'entryHash', valueString: att.proof.log.entryHash },
    { type: 'logId', valueString: att.proof.log.logId },
    { type: 'grantRef', valueString: att.consent.grantRef },
    { type: 'consentMethod', valueString: att.consent.method },
    ...(att.binding ? [{ type: 'inputsHash', valueString: att.binding.inputsHash }] : []),
    ...(att.proof.anchor ? [{ type: 'anchorRoot', valueString: att.proof.anchor.root }] : []),
  ];

  return {
    resourceType: 'AuditEvent',
    type: { system: DCM, code: '110110', display: 'Patient Record' },
    subtype: [{ system: NEXIFUSE_ACTION_SYSTEM, code: att.action }],
    action: ACTION[att.action],
    recorded: att.time.issuedAt,
    outcome: '0', // receipts record permitted actions; denials are not receipted
    purposeOfEvent: [{ coding: purposes }],
    agent: agents,
    source: {
      site: 'NexiFuse',
      observer: { identifier: { value: att.proof.log.logId }, display: 'NexiFuse receipt log' },
      type: [{ system: SOURCE_TYPE, code: '4', display: 'Application Server' }],
    },
    entity: [
      {
        what: { identifier: { system: URI, value: att.subject } },
        type: { system: ENTITY_TYPE, code: '1', display: 'Person' },
        role: { system: OBJECT_ROLE, code: '1', display: 'Patient' },
      },
      {
        what: { identifier: { system: NEXIFUSE_DRAW_SYSTEM, value: String(att.resource.drawId) } },
        type: { system: ENTITY_TYPE, code: '2', display: 'System Object' },
        role: { system: OBJECT_ROLE, code: '4', display: 'Domain Resource' },
        ...(att.resource.recordType ? { description: att.resource.recordType } : {}),
        detail: att.scope.fhir.map((t) => ({ type: 'fhirResourceType', valueString: t })),
      },
      {
        what: { identifier: { system: URI, value: receiptUri(att) } },
        type: { system: ENTITY_TYPE, code: '2', display: 'System Object' },
        role: { system: OBJECT_ROLE, code: '13', display: 'Security Resource' },
        detail: receiptDetail,
      },
    ],
  };
}
