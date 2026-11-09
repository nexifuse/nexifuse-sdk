/**
 * Receipts as FHIR R4 AuditEvents: the required R4 elements, the code mappings, and that
 * the resource carries identifiers and hashes only. (No HL7 validator runs here; the
 * checks below mirror the R4 AuditEvent cardinalities.)
 */
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { toFhirAuditEvent, type Attestation, type FhirAuditEvent } from '../src/index.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const bundle = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', '..', 'vectors', 'conformance.json'), 'utf8'));
const byName = (n: string): Attestation => structuredClone(bundle.cases.find((c: { name: string }) => c.name === n).attestation);

/** FHIR forbids null and empty strings, arrays and objects. */
function assertNoEmptyValues(v: unknown, at = '$') {
  assert.notEqual(v, null, at);
  assert.notEqual(v, undefined, at);
  if (typeof v === 'string') assert.ok(v.length > 0, at);
  if (Array.isArray(v)) {
    assert.ok(v.length > 0, at);
    for (const [i, x] of v.entries()) assertNoEmptyValues(x, `${at}[${i}]`);
  } else if (typeof v === 'object' && v !== null) {
    const entries = Object.entries(v);
    assert.ok(entries.length > 0, at);
    for (const [k, x] of entries) assertNoEmptyValues(x, `${at}.${k}`);
  }
}

test('a read receipt maps to an R4 AuditEvent with every required element', () => {
  const att = byName('valid-access');
  const ae: FhirAuditEvent = JSON.parse(JSON.stringify(toFhirAuditEvent(att)));
  assert.equal(ae.resourceType, 'AuditEvent');
  assert.deepEqual(ae.type, { system: 'http://dicom.nema.org/resources/ontology/DCM', code: '110110', display: 'Patient Record' });
  assert.equal(ae.action, 'R');
  assert.equal(ae.recorded, att.time.issuedAt);
  assert.equal(ae.outcome, '0');
  assert.equal(ae.agent.length, 1);
  assert.deepEqual(ae.agent[0]!.who, { identifier: { system: 'urn:ietf:rfc:3986', value: att.actor.did } });
  assert.equal(ae.agent[0]!.requestor, true);
  assert.equal(ae.source.observer.identifier.value, att.proof.log.logId);
  assert.deepEqual(ae.purposeOfEvent[0]!.coding, [{ system: 'http://terminology.hl7.org/CodeSystem/v3-ActReason', code: 'TREAT', display: 'treatment' }]);
  const [patient, record, receipt] = ae.entity;
  assert.equal(patient!.what.identifier.value, att.subject);
  assert.equal(patient!.role.code, '1');
  assert.equal(record!.what.identifier.value, String(att.resource.drawId));
  assert.deepEqual(record!.detail, [{ type: 'fhirResourceType', valueString: 'Observation' }]);
  assert.equal(receipt!.what.identifier.value, `urn:nexifuse:attestation:${att.id}`);
  assert.ok(receipt!.detail!.some((d) => d.type === 'entryHash' && d.valueString === att.proof.log.entryHash));
  assertNoEmptyValues(ae);
});

test('actions and purposes map to FHIR action codes and HL7 v3 ActReason codes', () => {
  const att = byName('valid-access');
  const action = (a: Attestation['action']) => toFhirAuditEvent({ ...att, action: a }).action;
  assert.deepEqual(['read', 'write', 'grant', 'revoke', 'derive'].map((a) => action(a as Attestation['action'])), ['R', 'C', 'U', 'U', 'E']);
  const purpose = (p: Attestation['purpose']) => toFhirAuditEvent({ ...att, purpose: p }).purposeOfEvent[0]!.coding.map((c) => c.code);
  assert.deepEqual(purpose('payment'), ['HPAYMT']);
  assert.deepEqual(purpose('operations'), ['HOPERAT']);
  assert.deepEqual(purpose('research'), ['HRESCH']);
  assert.deepEqual(purpose('patient-access'), ['PATRQT']);
  assert.equal(toFhirAuditEvent({ ...att, action: 'derive' }).subtype[0]!.code, 'derive');
});

test('break-glass, delegation, bindings and anchors are carried through', () => {
  const bg = byName('breakglass-reviewed-valid');
  assert.deepEqual(toFhirAuditEvent(bg).purposeOfEvent[0]!.coding.map((c) => c.code), ['TREAT', 'ETREAT']);

  const att = byName('valid-access');
  const delegated = toFhirAuditEvent({ ...att, actor: { ...att.actor, onBehalfOf: 'did:nxid:fcb1a7b6-93f4-5bf6-8c5f-1739f8c6a105' } });
  assert.deepEqual(delegated.agent[1], { type: { text: 'principal' }, who: { identifier: { system: 'urn:ietf:rfc:3986', value: 'did:nxid:fcb1a7b6-93f4-5bf6-8c5f-1739f8c6a105' } }, requestor: false });

  const derived = toFhirAuditEvent(byName('valid-action-derive-committed'));
  assert.ok(derived.entity[2]!.detail!.some((d) => d.type === 'inputsHash' && d.valueString.startsWith('kc:')));
  const anchored = toFhirAuditEvent(byName('anchored-valid'));
  assert.ok(anchored.entity[2]!.detail!.some((d) => d.type === 'anchorRoot'));
  assertNoEmptyValues(anchored);
});

test('the AuditEvent contains nothing the receipt does not', () => {
  const att = byName('valid-access');
  const receiptStrings = new Set<string>();
  const collect = (v: unknown) => {
    if (typeof v === 'string' || typeof v === 'number') receiptStrings.add(String(v));
    else if (v && typeof v === 'object') Object.values(v).forEach(collect);
  };
  collect(att);
  const fixed = /^(http|urn:ietf|urn:nexifuse:(action|draw)$)|^(AuditEvent|R|0|NexiFuse.*|Patient Record|Person|Patient|System Object|Domain Resource|Security Resource|Application Server|[0-9]+|[A-Z]+|treatment|principal|entryHash|logId|grantRef|consentMethod|fhirResourceType|requestor)$/;
  const walk = (v: unknown, at: string) => {
    if (typeof v === 'string' && !receiptStrings.has(v) && !fixed.test(v) && !v.startsWith('urn:nexifuse:')) assert.fail(`${at}: "${v}" is not from the receipt`);
    else if (v && typeof v === 'object') for (const [k, x] of Object.entries(v)) walk(x, `${at}.${k}`);
  };
  walk(toFhirAuditEvent(att), '$');
});
