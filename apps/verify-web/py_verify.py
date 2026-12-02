#!/usr/bin/env python3
"""
Bridge: verify one evidence bundle with the INDEPENDENT Python reference verifier.

This is the second implementation. It shares no code with the TypeScript engine —
it was written from the spec and is the thing that proves NexiFuse's verdicts are a
property of the receipt format, not of our code. The web front door runs both and
shows you they agree.

stdin:  {"attestation": {...}, "grant": {...}, "logSegment": [...], "didDocs": [...], "ctx": {...}}
stdout: {"ok": bool, "decision": "permit"|"deny", "checks": [...], "reasons": [...]}
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "conformance"))

from nexifuse_verify import Resolver, parse_time, verify  # noqa: E402


def main() -> int:
    try:
        payload = json.load(sys.stdin)
        with open(os.path.join(HERE, "..", "..", "vectors", "conformance.json"), encoding="utf-8") as fh:
            bundle_defaults = json.load(fh)
        # The server always sends the documents it verified with; the demo registry is
        # only for running this script by hand.
        did_docs = payload["didDocs"] if "didDocs" in payload else bundle_defaults["didDocs"]
        cctx = payload.get("ctx") or {}
        ctx = {
            "resolver": Resolver.from_did_docs(did_docs),
            "grant": payload.get("grant"),
            "log_segment": payload.get("logSegment"),
            "now": parse_time(cctx.get("now") or bundle_defaults["now"]),
            "allow_unsigned_grants": cctx.get("allowUnsignedGrants", False),
            "require_anchor": cctx.get("requireAnchor", False),
            "clock_skew_seconds": cctx.get("clockSkewSeconds", 60),
            "authorized_reviewers": set(cctx["authorizedReviewers"]) if cctx.get("authorizedReviewers") is not None else None,
            "approval_max_age_seconds": cctx.get("approvalMaxAgeSeconds"),
        }
        att = payload.get("attestation") or payload
        verdict = verify(att, ctx)
        print(json.dumps(verdict))
        return 0
    # Deliberately broad: this process is a verifier, so ANY unexpected condition
    # must become an explicit deny on stdout rather than a stack trace the caller
    # might read as "no objection raised".
    except Exception as exc:  # noqa: BLE001 - fail closed, loudly
        print(json.dumps({"error": str(exc), "ok": False, "decision": "deny"}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
