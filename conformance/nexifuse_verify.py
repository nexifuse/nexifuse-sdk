"""
NexiFuse Attestation verifier - independent Python reference implementation.

This is a SECOND, from-scratch implementation of verify() (the TypeScript engine is
the first). It exists to prove the spec is implementation-independent: both must
reproduce the golden verdicts in vectors/conformance.json (brief Phase 0 exit
criterion). It is also the shape a hospital's own auditor tool or a partner would
build to verify attestations with zero trust in NexiFuse.

Only stdlib + `cryptography` (for Ed25519). No NexiFuse code is imported.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key


# ---------------------------------------------------------------------------
# canonicalization (RFC 8785 / JCS) - MUST match the TS canonicalize() byte for byte.
# Checked against the RFC's number table and the reference test data
# (vectors/jcs-rfc8785.json) by conformance/run.py.
# ---------------------------------------------------------------------------
def _jcs_number(v: float) -> str:
    """ECMAScript Number::toString, as RFC 8785 section 3.2.2.3 requires."""
    if math.isnan(v) or math.isinf(v):
        raise ValueError("JCS: NaN and Infinity are not representable in JSON")
    if v == 0:
        return "0"  # also -0
    if v < 0:
        return "-" + _jcs_number(-v)
    # repr() gives the shortest digit string that round-trips - the digits ECMAScript
    # uses. Only the layout differs, so re-lay them out: value = 0.s * 10**n.
    mantissa, _, exp = repr(v).partition("e")
    int_part, _, frac = mantissa.partition(".")
    digits = (int_part + frac).lstrip("0")
    s = digits.rstrip("0")
    k = len(s)
    n = k + int(exp or 0) - len(frac) + (len(digits) - k)
    if k <= n <= 21:
        return s + "0" * (n - k)
    if 0 < n <= 21:
        return s[:n] + "." + s[n:]
    if -6 < n <= 0:
        return "0." + "0" * -n + s
    e = n - 1
    head = s if k == 1 else s[0] + "." + s[1:]
    return f"{head}e{'+' if e > 0 else '-'}{abs(e)}"


def canonical(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _jcs_number(float(value))
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(canonical(v) for v in value) + "]"
    if isinstance(value, dict):
        # Sort by UTF-16 code units (as JavaScript does), not by code point: the two
        # disagree for characters outside the Basic Multilingual Plane.
        items = sorted(value.items(), key=lambda kv: kv[0].encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + canonical(v) for k, v in items) + "}"
    raise TypeError(f"JCS: unsupported type {type(value).__name__}")


def canonical_bytes(value: Any) -> bytes:
    return canonical(value).encode("utf-8")


def sha256_ref(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def hash_ref_of(value: Any) -> str:
    return sha256_ref(canonical_bytes(value))


def b64url_decode(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def parse_time(s: str) -> float:
    return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()


# ---------------------------------------------------------------------------
# JWS (compact, EdDSA)
# ---------------------------------------------------------------------------
B64URL_SEGMENT = re.compile(r"[A-Za-z0-9_-]*")


def b64url_decode_strict(s: str) -> bytes:
    """Canonical base64url only: the default decoder skips foreign characters and stray
    trailing bits, which would give one signature many valid spellings."""
    if not B64URL_SEGMENT.fullmatch(s):
        raise ValueError("JWS segment is not base64url")
    raw = b64url_decode(s)
    if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != s:
        raise ValueError("JWS segment is not canonical base64url")
    return raw


def decode_jws(jws: str) -> tuple[dict, bytes, bytes, bytes]:
    h, p, sig = jws.split(".")
    header = json.loads(b64url_decode_strict(h))
    return header, b64url_decode_strict(p), b64url_decode_strict(sig), (h + "." + p).encode("ascii")


def ed25519_verify(key: Ed25519PublicKey, signature: bytes, data: bytes) -> bool:
    """Ed25519 over raw bytes. Checked against RFC 8032 and Wycheproof (conformance/run.py)."""
    try:
        key.verify(signature, data)
        return True
    except InvalidSignature:
        return False


def verify_jws(jws: str, public_pem: str) -> tuple[bool, str]:
    try:
        _, _, sig, signing_input = decode_jws(jws)
        key = load_pem_public_key(public_pem.encode())
        if not isinstance(key, Ed25519PublicKey):
            return False, "only EdDSA supported in this reference verifier"
        return (True, "") if ed25519_verify(key, sig, signing_input) else (False, "signature mismatch")
    except Exception as e:  # noqa: BLE001
        return False, f"verify error: {e}"


# ---------------------------------------------------------------------------
# Merkle (RFC 6962 style, domain-separated) - matches TS anchor/merkle.ts
# ---------------------------------------------------------------------------
def _leaf(data: str) -> bytes:
    return hashlib.sha256(b"\x00" + data.encode("utf-8")).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion(proof: dict, root: str) -> bool:
    acc = _leaf(proof["leaf"])
    for step in proof["steps"]:
        sib = bytes.fromhex(step["hash"])
        acc = _node(sib, acc) if step["side"] == "L" else _node(acc, sib)
    return "sha256:" + acc.hex() == root


# ---------------------------------------------------------------------------
# verification context + result
# ---------------------------------------------------------------------------
@dataclass
class Resolver:
    kid_to_pem: dict[str, str] = field(default_factory=dict)
    did_first_pem: dict[str, str] = field(default_factory=dict)

    @staticmethod
    def from_did_docs(docs: list[dict]) -> Resolver:
        r = Resolver()
        for d in docs:
            for i, vm in enumerate(d.get("verificationMethod", [])):
                r.kid_to_pem[vm["id"]] = vm["publicKeyPem"]
                if i == 0:
                    r.did_first_pem[d["id"]] = vm["publicKeyPem"]
        return r

    def resolve_key(self, kid: str) -> str | None:
        if kid in self.kid_to_pem:
            return self.kid_to_pem[kid]
        did = kid.split("#")[0]
        return self.did_first_pem.get(did)


def _check(checks: list[dict], name: str, ok: bool, severity: str, reason: str | None = "") -> None:
    checks.append({"name": name, "ok": ok, "severity": severity, "reason": reason})


def grant_valid_at(grant: dict, at: str) -> tuple[bool, str]:
    t = parse_time(at)
    if parse_time(grant["issuedAt"]) > t:
        return False, "grant not yet issued at time"
    if grant.get("expiresAt") and parse_time(grant["expiresAt"]) < t:
        return False, "grant expired before time"
    if grant.get("revokedAt") and parse_time(grant["revokedAt"]) <= t:
        return False, "grant revoked at/before time"
    return True, ""


def grant_signing_body(grant: dict) -> dict:
    return {k: v for k, v in grant.items() if k not in ("proof", "revokedAt")}


# A receipt's binding.inputsHash: a keyed commitment "kc:<64 hex>" (sealed/v2 records,
# keyed input commitments) or a plain "sha256:<64 hex>". fullmatch, not match: in Python
# a trailing "$" would also accept a trailing newline, which the TS regex rejects.
BINDING_REF = re.compile(r"(?:kc|sha256):[0-9a-f]{64}")


# The proof is unsigned, so it may carry only the fields verification checks.
PROOF_FIELDS = {"actorSig", "log", "anchor", "zk"}
LOG_FIELDS = {"logId", "seq", "prevHash", "entryHash"}
ANCHOR_FIELDS = {"network", "root", "inclusion"}


# Reviewer-signed approvals (see verify_approval). The fixed shape keeps PHI out.
APPROVAL_FIELDS = {"obligationId", "reviewer", "subject", "action", "drawId", "evidenceRef",
                   "approvedAt", "expiresAt", "nonce", "sig"}
ACTIONS = {"read", "write", "grant", "revoke", "derive"}
RFC3339 = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})")


def _is_int(v: Any) -> bool:
    """A JSON number that JavaScript's Number.isSafeInteger accepts."""
    return (isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)
            and float(v).is_integer() and abs(v) <= 2**53 - 1)


def _rfc3339(v: Any) -> float | None:
    if not isinstance(v, str) or not RFC3339.fullmatch(v):
        return None
    try:
        return parse_time(v)
    except ValueError:
        return None


def approvals_issue(att: dict) -> str | None:
    approvals = att.get("approvals")
    if approvals is None:
        return None
    if not isinstance(approvals, list):
        return "approvals must be an array"
    for i, ap in enumerate(approvals):
        at = f"approvals[{i}]"
        if not isinstance(ap, dict):
            return f"{at} required object"
        for f in ("obligationId", "reviewer", "subject", "evidenceRef", "nonce", "sig"):
            if not isinstance(ap.get(f), str) or not ap[f]:
                return f"{at}.{f}: required non-empty string"
        if _rfc3339(ap.get("approvedAt")) is None:
            return f"{at}.approvedAt: must be RFC3339"
        if _rfc3339(ap.get("expiresAt")) is None:
            return f"{at}.expiresAt: must be RFC3339"
        if ap.get("action") not in ACTIONS:
            return f"{at}.action: unknown action verb"
        if not _is_int(ap.get("drawId")):
            return f"{at}.drawId: must be an integer"
        if not ap["reviewer"].startswith("did:"):
            return f"{at}.reviewer: must be a DID"
        extra = sorted(set(ap) - APPROVAL_FIELDS)
        if extra:
            return f"{at}.{extra[0]}: unexpected field (approvals carry no free-form data)"
    return None


def is_human_review(obligation_id: str) -> bool:
    return re.search(r"break-?glass|human-approval", obligation_id, re.IGNORECASE) is not None


def verify_approval(ap: dict, att: dict, obligation_id: str, ctx: dict) -> tuple[bool, str]:
    """An approval discharges `obligation_id` on this receipt only if it names the same
    obligation, subject, action and record; comes from an authorized reviewer who is not the
    actor; was valid when the receipt was issued; and carries that reviewer's signature."""
    if not isinstance(ap.get("sig"), str) or not ap["sig"]:
        return False, "approval is unsigned"
    if ap.get("obligationId") != obligation_id:
        return False, f"approval is for obligation {ap.get('obligationId')}, not {obligation_id}"
    if ap.get("subject") != att["subject"]:
        return False, "approval subject differs from attestation subject"
    if ap.get("action") != att["action"]:
        return False, f"approval is for action {ap.get('action')}, not {att['action']}"
    if ap.get("drawId") != att["resource"]["drawId"]:
        return False, f"approval is for draw {ap.get('drawId')}, not {att['resource']['drawId']}"
    if ap.get("reviewer") == att["actor"]["did"]:
        return False, "reviewer cannot approve their own access (self-approval)"
    reviewers = ctx.get("authorized_reviewers")
    if reviewers is None:
        return False, "no authorized reviewers configured, so no approval can be accepted"
    if ap["reviewer"] not in reviewers:
        return False, f"reviewer {ap['reviewer']} is not an authorized approver"
    approved, expires = _rfc3339(ap.get("approvedAt")), _rfc3339(ap.get("expiresAt"))
    if approved is None or expires is None:
        return False, "approval time is not valid"
    if expires <= approved:
        return False, "approval expiresAt must be after approvedAt"
    issued = parse_time(att["time"]["issuedAt"])
    skew = ctx.get("clock_skew_seconds", 60)
    if issued + skew < approved:
        return False, "approval was used before it was given"
    if issued - skew > expires:
        return False, "approval had expired when it was used"
    max_age = ctx.get("approval_max_age_seconds")
    if max_age is not None and issued - approved > max_age:
        return False, "approval is stale (outside freshness window)"
    try:
        header, payload, _, _ = decode_jws(ap["sig"])
    except Exception as e:  # noqa: BLE001
        return False, f"approval sig decode: {e}"
    if header.get("kid", "").split("#")[0] != ap["reviewer"]:
        return False, "approval not signed by its reviewer"
    if payload != canonical_bytes({k: v for k, v in ap.items() if k != "sig"}):
        return False, "approval signature payload does not match approval body"
    pem = ctx["resolver"].resolve_key(header["kid"])
    if pem is None:
        return False, f"cannot resolve reviewer key {header['kid']}"
    return verify_jws(ap["sig"], pem)


def _extra_fields(obj: Any, allowed: set[str], at: str) -> str | None:
    if not isinstance(obj, dict):
        return f"{at} must be an object"
    extra = sorted(set(obj) - allowed)
    return f"{at}.{extra[0]}: unexpected field (proofs are unsigned)" if extra else None


def shape_issue(att: dict) -> str | None:
    """Field checks beyond schema/proof/actor, mirroring the TS validateShape() rules that
    the golden vectors exercise."""
    proof = att["proof"]
    issue = _extra_fields(proof, PROOF_FIELDS, "proof")
    if issue is None and isinstance(proof, dict):
        issue = _extra_fields(proof.get("log"), LOG_FIELDS, "proof.log")
        if issue is None and "anchor" in proof:
            issue = _extra_fields(proof["anchor"], ANCHOR_FIELDS, "proof.anchor")
    if issue:
        return issue
    obligations = att.get("policy", {}).get("obligations") if isinstance(att.get("policy"), dict) else None
    if not isinstance(obligations, list):
        return "policy.obligations must be an array"
    for i, o in enumerate(obligations):
        if not (isinstance(o, dict) and isinstance(o.get("id"), str) and isinstance(o.get("fulfilled"), bool)):
            return f"policy.obligations[{i}] must be {{ id: string, fulfilled: boolean }}"
    return approvals_issue(att) or binding_issue(att)


def binding_issue(att: dict) -> str | None:
    binding = att.get("binding")
    if binding is None:
        return "derive attestations must bind inputsHash" if att.get("action") == "derive" else None
    ref = binding.get("inputsHash") if isinstance(binding, dict) else None
    if not isinstance(ref, str) or not BINDING_REF.fullmatch(ref):
        return 'binding.inputsHash must be "kc:<64 hex>" or "sha256:<64 hex>"'
    return None


def verify(att: dict, ctx: dict) -> dict:
    checks: list[dict] = []
    resolver: Resolver = ctx["resolver"]
    core = {k: v for k, v in att.items() if k != "proof"}
    core_bytes = canonical_bytes(core)

    # 1. shape (light) + signature
    ok_shape = att.get("schema") == "nexifuse.attest/v1" and "proof" in att and "actor" in att
    shape_reason = "" if ok_shape else "not a v1 attestation"
    if ok_shape and (issue := shape_issue(att)):
        ok_shape, shape_reason = False, issue
    _check(checks, "shape", ok_shape, "required", shape_reason)
    if not ok_shape:
        return _finalize(checks)

    proof = att["proof"]
    try:
        header, payload, _, _ = decode_jws(proof["actorSig"])
        controller = header["kid"].split("#")[0]
        if controller != att["actor"]["did"]:
            _check(checks, "signature", False, "required", f"signed by {controller}, not actor {att['actor']['did']}")
        else:
            pem = resolver.resolve_key(header["kid"])
            if pem is None:
                _check(checks, "signature", False, "required", f"cannot resolve actor key {header['kid']}")
            elif payload != core_bytes:
                _check(checks, "signature", False, "required", "signature payload does not match attestation core")
            else:
                ok, reason = verify_jws(proof["actorSig"], pem)
                _check(checks, "signature", ok, "required", reason)
    except Exception as e:  # noqa: BLE001
        _check(checks, "signature", False, "required", f"signature error: {e}")

    # 2. log-inclusion
    core_hash = sha256_ref(core_bytes)
    log = proof["log"]
    body = {"logId": log["logId"], "seq": log["seq"], "prevHash": log["prevHash"],
            "attId": att["id"], "coreHash": core_hash, "actorSig": proof["actorSig"]}
    recomputed = sha256_ref(canonical_bytes(body))
    seg = ctx.get("log_segment")
    if recomputed != log["entryHash"]:
        _check(checks, "log-inclusion", False, "required", f"entryHash does not commit to this core/sig ({recomputed})")
    elif seg:
        present = next((e for e in seg if e["seq"] == log["seq"]), None)
        if not present:
            _check(checks, "log-inclusion", False, "required", f"seq {log['seq']} not in provided segment")
        elif present["entryHash"] != log["entryHash"]:
            _check(checks, "log-inclusion", False, "required", "segment entry hash differs")
        else:
            # Walk the WHOLE segment, starting from genesis. Starting at index 1
            # silently accepts a forged first entry (see vector: log-forged-first-entry).
            GENESIS_PREV = "sha256:" + "0" * 64
            chain_ok, reason = True, ""
            prev = None
            for cur in seg:
                expected_prev = prev["entryHash"] if prev else GENESIS_PREV
                expected_seq = prev["seq"] + 1 if prev else 0
                cur_body = {
                    "logId": cur["logId"], "seq": cur["seq"], "prevHash": cur["prevHash"],
                    "attId": cur["attId"], "coreHash": cur["coreHash"], "actorSig": cur["actorSig"],
                }
                if cur["prevHash"] != expected_prev:
                    chain_ok, reason = False, f"broken at seq {cur['seq']}: prevHash mismatch"
                elif cur["seq"] != expected_seq:
                    chain_ok, reason = False, f"broken at seq {cur['seq']}: seq mismatch"
                elif sha256_ref(canonical_bytes(cur_body)) != cur["entryHash"]:
                    chain_ok, reason = False, f"broken at seq {cur['seq']}: entryHash mismatch"
                if not chain_ok:
                    break
                prev = cur
            _check(checks, "log-inclusion", chain_ok, "required", reason if not chain_ok else "present and chained")
    else:
        _check(checks, "log-inclusion", True, "required", "entryHash self-consistent (no segment provided)")

    # 3. anchor - TWO SEPARATE FACTS: merkle-inclusion + anchor-notarization.
    # This reference verifier is offline (no external anchorVerifier), so under strict
    # mode (require_anchor) notarization cannot be confirmed and must fail closed.
    anchor = proof.get("anchor")
    strict = bool(ctx.get("require_anchor"))
    if anchor:
        struct_ok = False
        reason = ""
        try:
            decoded = json.loads(b64url_decode(anchor["inclusion"]))
            mp = decoded["proof"]
            if mp["leaf"] != log["entryHash"]:
                reason = "inclusion proof is for a different entry hash"
            elif not verify_inclusion(mp, anchor["root"]):
                reason = "merkle inclusion does not reconstruct the anchored root"
            else:
                struct_ok = True
        except Exception as e:  # noqa: BLE001
            reason = f"inclusion decode: {e}"
        _check(checks, "merkle-inclusion", struct_ok, "required",
               None if struct_ok else reason)
        if strict:
            _check(checks, "anchor-notarization", False, "required",
                   "strict anchoring requires external confirmation but no anchorVerifier was provided")
        else:
            _check(checks, "anchor-notarization", True, "optional",
                   "external notarization not checked (no verifier)")
    elif strict:
        _check(checks, "merkle-inclusion", False, "required", "strict anchoring required but no anchor is present")
        _check(checks, "anchor-notarization", False, "required", "strict anchoring required but no anchor is present")
    else:
        _check(checks, "anchor-notarization", True, "optional", "no anchor (not required within this trust domain)")

    # 4. consent + 5. scope
    # Break-glass: emergency access with no third-party grant. Accepted ONLY when the
    # human-review obligation was discharged; an unreviewed emergency access never
    # verifies. (Step 7 independently re-checks all obligations.)
    # A human-review obligation (break-glass, human-approval) is discharged only by a valid
    # reviewer-signed approval bound into the receipt, never by a `fulfilled: true` flag.
    # The data subject's own write/grant/revoke discharges human-approval by their signature.
    is_break_glass = att["consent"].get("method") == "break-glass"
    review_ids = [o["id"] for o in att["policy"]["obligations"] if is_human_review(o["id"])]
    approved: set[str] = set()
    approval_why: dict[str, str] = {}
    for oid in review_ids:
        why = "no signed approval"
        for ap in att.get("approvals") or []:
            if ap.get("obligationId") != oid:
                continue
            ok, why = verify_approval(ap, att, oid, ctx)
            if ok:
                approved.add(oid)
                break
        if oid not in approved:
            approval_why[oid] = why
    actor = att["actor"]
    owner_self_access = (
        actor.get("did") == att.get("subject")
        and actor.get("role") == "PATIENT"
        and actor.get("kind") == "human"
    )
    self_mutation = owner_self_access and att["action"] in ("write", "grant", "revoke")
    if self_mutation:
        for oid in review_ids:
            if re.search(r"human-approval", oid, re.IGNORECASE):
                approved.add(oid)
                approval_why.pop(oid, None)
    bg_ids = [oid for oid in review_ids if re.search(r"break-?glass", oid, re.IGNORECASE)]
    review_discharged = bool(bg_ids) and all(oid in approved for oid in bg_ids)
    if is_break_glass and review_discharged:
        _check(checks, "consent", True, "required", "break-glass (emergency access, human review discharged)")
        sp = []
        rfhir = att["resource"].get("fhir")
        if rfhir and not all(s in att["scope"]["fhir"] for s in rfhir):
            sp.append("resource fhir types exceed declared scope")
        if att["scope"].get("minimumNecessary") is not True:
            sp.append("minimumNecessary must be asserted true")
        _check(checks, "scope", len(sp) == 0, "required", "; ".join(sp))
    elif is_break_glass:
        why = "; ".join(f"{oid}: {approval_why[oid]}" for oid in bg_ids if oid in approval_why)
        _check(checks, "consent", False, "required",
               f"break-glass access without valid reviewer-signed approval evidence ({why or 'no review obligation'})")
        _check(checks, "scope", False, "required", "not evaluated: break-glass consent failed")
    # Self-access: the patient acting on their own record is self-consented.
    # Matching DIDs alone is not enough: an agent that names itself as subject
    # is not the data owner.
    elif att["actor"]["did"] == att["subject"]:
        if not owner_self_access:
            _check(checks, "consent", False, "required", "self-access requires the patient actor")
            _check(checks, "scope", False, "required", "not evaluated: consent failed")
        else:
            _check(checks, "consent", True, "required", "self-access (actor is the data subject)")
            sp = []
            rfhir = att["resource"].get("fhir")
            if rfhir and not all(s in att["scope"]["fhir"] for s in rfhir):
                sp.append("resource fhir types exceed declared scope")
            if att["scope"].get("minimumNecessary") is not True:
                sp.append("minimumNecessary must be asserted true")
            _check(checks, "scope", len(sp) == 0, "required", "; ".join(sp))
    else:
        grant = ctx.get("grant")
        if grant and grant.get("grantRef") != att["consent"]["grantRef"]:
            grant = None
        if not grant:
            _check(checks, "consent", False, "required", f"grant {att['consent']['grantRef']} not available")
        else:
            problems = []
            if grant["subject"] != att["subject"]:
                problems.append(f"grant subject {grant['subject']} != attestation subject {att['subject']}")
            if grant["grantee"] != att["actor"]["did"]:
                problems.append(f"grant grantee {grant['grantee']} != actor {att['actor']['did']}")
            if grant["resource"]["drawId"] != att["resource"]["drawId"]:
                problems.append("grant drawId mismatch")
            if att["purpose"] not in grant["purpose"]:
                problems.append(f"purpose {att['purpose']} not authorized by grant")
            if grant.get("proof", {}).get("sig"):
                gh, gp, _, _ = decode_jws(grant["proof"]["sig"])
                gctrl = gh["kid"].split("#")[0]
                if gctrl != grant["subject"]:
                    problems.append(f"grant signed by {gctrl}, not subject {grant['subject']}")
                else:
                    gpem = resolver.resolve_key(gh["kid"])
                    if gpem is None:
                        problems.append(f"cannot resolve grant signing key {gh['kid']}")
                    elif gp != canonical_bytes(grant_signing_body(grant)):
                        problems.append("grant signature payload does not match grant body")
                    else:
                        gok, greason = verify_jws(grant["proof"]["sig"], gpem)
                        if not gok:
                            problems.append(f"grant signature: {greason}")
            elif not ctx.get("allow_unsigned_grants"):
                problems.append("grant is not patient-signed")
            valid, vreason = grant_valid_at(grant, att["time"]["issuedAt"])
            if not valid:
                problems.append(f"grant invalid at issuedAt: {vreason}")
            _check(checks, "consent", len(problems) == 0, "required", "; ".join(problems))

            sp = []
            req_scope = att["scope"]["fhir"]
            if not all(s in grant["scope"]["fhir"] for s in req_scope):
                sp.append(f"requested scope {req_scope} exceeds grant {grant['scope']['fhir']}")
            rfhir = att["resource"].get("fhir")
            if rfhir and not all(s in req_scope for s in rfhir):
                sp.append("resource fhir types exceed declared scope")
            if att["scope"].get("minimumNecessary") is not True:
                sp.append("minimumNecessary must be asserted true")
            _check(checks, "scope", len(sp) == 0, "required", "; ".join(sp))

    # 6. freshness
    skew = ctx.get("clock_skew_seconds", 60)
    nb, ia, ex = parse_time(att["time"]["notBefore"]), parse_time(att["time"]["issuedAt"]), parse_time(att["time"]["expiresAt"])
    order_ok = nb - skew <= ia <= ex + skew and nb <= ex + skew
    _check(checks, "freshness", order_ok, "required", "" if order_ok else "time window inconsistent")
    now = ctx.get("now")
    if now is not None:
        active = now + skew >= nb and now - skew <= ex
        _check(checks, "currently-active", active, "optional", "" if active else "outside validity window now")

    # 7. policy
    pp = []
    if att["policy"]["decision"] != "permit":
        pp.append(f"policy decision is {att['policy']['decision']}")
    unfulfilled = [o["id"] for o in att["policy"]["obligations"] if not o.get("fulfilled")]
    if unfulfilled:
        pp.append("unfulfilled obligations: " + ", ".join(unfulfilled))
    for o in att["policy"]["obligations"]:
        if o.get("fulfilled") and is_human_review(o["id"]) and o["id"] not in approved:
            pp.append(f"obligation {o['id']} marked fulfilled without valid reviewer-signed approval evidence "
                      f"({approval_why.get(o['id'], 'no signed approval')})")
    _check(checks, "policy", len(pp) == 0, "required", "; ".join(pp))

    return _finalize(checks)


def _finalize(checks: list[dict]) -> dict:
    failed = [c for c in checks if c["severity"] == "required" and not c["ok"]]
    ok = len(failed) == 0
    reasons = [f"{c['name']}: {c['reason']}" for c in checks if not c["ok"] and c["reason"]]
    return {"ok": ok, "decision": "permit" if ok else "deny", "checks": checks, "reasons": reasons}
