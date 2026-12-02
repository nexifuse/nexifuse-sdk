#!/usr/bin/env python3
"""
Conformance runner: replay vectors/conformance.json through the independent Python
verifier and assert every verdict matches the frozen expectation. Exit 0 iff the
Python reference implementation agrees with the TypeScript engine on all vectors.

First it checks the Python canonicalizer against RFC 8785 (vectors/jcs-rfc8785.json,
vectors/jcs-number-samples.json): every signature covers canonical bytes, so the two
verifiers can only agree if they canonicalize identically. Then its signature and Merkle
checks against RFC 8032, RFC 8037 A.4, Wycheproof Ed25519 and RFC 9162.

Usage: python3 conformance/run.py
"""
import base64
import json
import os
import struct
import sys

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from nexifuse_verify import Resolver, canonical, ed25519_verify, parse_time, verify, verify_inclusion, verify_jws

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "vectors")
BUNDLE = os.path.join(VECTORS, "conformance.json")

GREEN, RED, DIM, RESET = "\033[32m", "\033[31m", "\033[2m", "\033[0m"


def _double(hex_ieee754: str) -> float:
    return float(struct.unpack(">d", bytes.fromhex(hex_ieee754))[0])


def check_jcs() -> int:
    """RFC 8785 conformance of canonical(). Returns the number of failures."""
    with open(os.path.join(VECTORS, "jcs-rfc8785.json"), encoding="utf-8") as fh:
        rfc = json.load(fh)
    with open(os.path.join(VECTORS, "jcs-number-samples.json"), encoding="utf-8") as fh:
        samples = json.load(fh)["samples"]
    failures: list[str] = []
    for c in rfc["cases"]:
        if canonical(json.loads(c["input"])) != c["canonical"]:
            failures.append(f"case {c['name']}")
    for n in rfc["numbers"]:
        try:
            got = canonical(_double(n["ieee754"]))
            if n.get("error") or got != n["canonical"]:
                failures.append(f"number {n['ieee754']} -> {got}")
        except ValueError:
            if not n.get("error"):
                failures.append(f"number {n['ieee754']} rejected")
    failures += [f"sample {h} -> {canonical(_double(h))}, want {want}" for h, want in samples if canonical(_double(h)) != want]
    total = len(rfc["cases"]) + len(rfc["numbers"]) + len(samples)
    if failures:
        print(f"{RED}✗ RFC 8785: {len(failures)}/{total} canonicalization checks fail{RESET}")
        for f in failures[:10]:
            print(f"        {DIM}{f}{RESET}")
    else:
        print(f"{GREEN}✓ RFC 8785: canonical() matches all {total} JCS checks{RESET}\n")
    return len(failures)


def _load(name: str) -> dict:
    with open(os.path.join(VECTORS, name), encoding="utf-8") as fh:
        return json.load(fh)


def check_signatures_and_merkle() -> int:
    """RFC 8032, RFC 8037 A.4, Wycheproof Ed25519 and RFC 9162 Merkle. Returns the number of failures."""
    failures: list[str] = []
    for v in _load("ed25519-rfc8032.json")["tests"]:
        sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(v["secretKey"]))
        pk = sk.public_key()
        raw = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        msg, sig = bytes.fromhex(v["message"]), bytes.fromhex(v["signature"])
        if raw.hex() != v["publicKey"] or not ed25519_verify(pk, sig, msg):
            failures.append(f"RFC 8032 {v['name']}")
    eddsa = next(t for t in _load("jws-rfc7515-rfc8037.json")["tests"] if t["alg"] == "EdDSA")
    x = base64.urlsafe_b64decode(eddsa["jwk"]["x"] + "==")
    spki = serialization.PublicFormat.SubjectPublicKeyInfo
    pem = Ed25519PublicKey.from_public_bytes(x).public_bytes(serialization.Encoding.PEM, spki).decode()
    if verify_jws(eddsa["jws"], pem) != (True, ""):
        failures.append("RFC 8037 A.4 JWS does not verify")
    if verify_jws(eddsa["jws"][:-2] + ("AA" if not eddsa["jws"].endswith("AA") else "BA"), pem)[0]:
        failures.append("RFC 8037 A.4 JWS verifies with an altered signature")
    wyche = 0
    for g in _load("wycheproof-ed25519.json")["groups"]:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(g["publicKey"]))
        for t in g["tests"]:
            wyche += 1
            if ed25519_verify(key, bytes.fromhex(t["sig"]), bytes.fromhex(t["msg"])) != (t["result"] == "valid"):
                failures.append(f"Wycheproof Ed25519 tcId {t['tcId']} ({t['result']})")
    merkle = _load("merkle-rfc9162.json")
    leaves = [bytes.fromhex(h).decode("ascii") for h in merkle["leaves"]]
    for p in merkle["inclusion"]:
        steps = [{"hash": h, "side": s} for h, s in zip(p["path"], p["sides"], strict=True)]
        proof = {"leaf": leaves[p["leafIndex"]], "steps": steps}
        if not verify_inclusion(proof, "sha256:" + p["root"]):
            failures.append(f"RFC 9162 inclusion leaf {p['leafIndex']} of {p['treeSize']}")
        if verify_inclusion({**proof, "leaf": leaves[(p["leafIndex"] + 1) % 8]}, "sha256:" + p["root"]):
            failures.append(f"RFC 9162 inclusion accepts a swapped leaf ({p['leafIndex']} of {p['treeSize']})")
    if failures:
        print(f"{RED}✗ signature/Merkle vectors: {len(failures)} failures{RESET}")
        for f in failures[:10]:
            print(f"        {DIM}{f}{RESET}")
    else:
        print(f"{GREEN}✓ RFC 8032, RFC 8037 A.4, Wycheproof Ed25519 ({wyche}) and RFC 9162 inclusion all hold{RESET}\n")
    return len(failures)


def main() -> int:
    if check_jcs() or check_signatures_and_merkle():
        return 1
    with open(BUNDLE, encoding="utf-8") as fh:
        bundle = json.load(fh)
    resolver = Resolver.from_did_docs(bundle["didDocs"])
    failures = 0

    print(f"NexiFuse conformance (Python reference verifier) - {len(bundle['cases'])} vectors\n")
    for c in bundle["cases"]:
        cctx = c.get("ctx") or {}
        now_iso = cctx.get("now") or bundle["now"]
        ctx = {
            "resolver": resolver,
            "grant": c.get("grant"),
            "log_segment": c.get("logSegment"),
            "now": parse_time(now_iso),
            "allow_unsigned_grants": cctx.get("allowUnsignedGrants", False),
            "require_anchor": cctx.get("requireAnchor", False),
            "clock_skew_seconds": cctx.get("clockSkewSeconds", 60),
            "authorized_reviewers": set(cctx["authorizedReviewers"]) if "authorizedReviewers" in cctx else None,
            "approval_max_age_seconds": cctx.get("approvalMaxAgeSeconds"),
        }
        verdict = verify(c["attestation"], ctx)

        ok = verdict["ok"] == c["expect"]["ok"]
        # named required checks that must have failed
        for name in c["expect"].get("failing", []):
            chk = next((x for x in verdict["checks"] if x["name"] == name), None)
            if chk is None or chk["severity"] != "required" or chk["ok"]:
                ok = False

        mark = f"{GREEN}PASS{RESET}" if ok else f"{RED}FAIL{RESET}"
        exp = "ok" if c["expect"]["ok"] else "deny"
        print(f"  {mark}  {c['name']:<38} expect={exp}")
        if not ok:
            failures += 1
            print(f"        {DIM}got ok={verdict['ok']}  reasons: {'; '.join(verdict['reasons'])}{RESET}")

    print()
    if failures:
        print(f"{RED}✗ {failures}/{len(bundle['cases'])} vectors disagree - Python and TS verifiers do NOT match.{RESET}")
        return 1
    print(f"{GREEN}✓ all {len(bundle['cases'])} vectors agree - two independent verify() implementations match.{RESET}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
