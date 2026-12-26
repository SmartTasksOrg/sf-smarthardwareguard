"""The evidence layer - the auditor-facing crown jewel.

Each verification is emitted as an in-toto Statement with a SmartHardwareGuard predicate carrying a
measurement COMMITMENT (a hash, never raw internals), the reference-set hash, and framework control tags.
The bundle is signed and **offline-verifiable**: a third party (TORK, an ISO/NIST auditor) recomputes the
verdict commitment and checks the signature from public material alone - no source, no secrets, no live call.

Prototype signing is HMAC (verifier needs the shared verify key); PRODUCTION uses asymmetric signatures
(Sigstore/cosign) so the verifier needs only the PUBLIC key. The bundle format is identical either way.

Coverage is honest: a control counts only if it is BOTH mapped here AND backed by a passing test.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os

PREDICATE_TYPE = "https://smarttasks.cloud/HardwareGuard/v1"
_DATA = os.path.join(os.path.dirname(__file__), "data", "control_map.json")


def _canon(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def load_control_map(path: str = _DATA) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)["claims"]


def build_statement(verdict, control_claims, control_map=None, now=0.0, ref_hash="") -> dict:
    cm = control_map if control_map is not None else load_control_map()
    tags = {}
    for claim in control_claims:
        if claim in cm:
            tags[claim] = cm[claim]
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": verdict.principal, "digest": {"sha256-commitment": verdict.measurement_commitment}}],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "verdict": "attested" if verdict.attested else "denied",
            "reason": verdict.reason,
            "backend": verdict.backend,
            "ref_version": verdict.ref_version,
            "ref_hash": ref_hash,
            "measurement_commitment": verdict.measurement_commitment,
            "salt": getattr(verdict, "salt", ""),   # blinding salt, so an auditor can recompute the commitment
            "control_tags": tags,
            "ts": now,
        },
    }


def sign_bundle(secret: bytes, statement: dict) -> dict:
    sig = hmac.new(secret, _canon(statement), hashlib.sha256).hexdigest()
    return {"statement": statement, "signature": sig, "sig_alg": "hmac-sha256(prototype; prod=asymmetric)"}


def verify_bundle(secret: bytes, bundle: dict, expected_commitment: str | None = None) -> tuple[bool, str]:
    """Offline verification from public material only (no source, no secrets besides the verify key)."""
    st = bundle.get("statement")
    if st is None:
        return False, "no_statement"
    want = hmac.new(secret, _canon(st), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(bundle.get("signature", ""), want):
        return False, "bad_signature"
    if st.get("predicateType") != PREDICATE_TYPE:
        return False, "wrong_predicate"
    if expected_commitment is not None and st["predicate"]["measurement_commitment"] != expected_commitment:
        return False, "commitment_mismatch"
    return True, "ok"


def coverage_report(tested_claims, control_map=None) -> dict:
    """Controls covered = claims that are BOTH mapped AND in `tested_claims` (passing tests)."""
    cm = control_map if control_map is not None else load_control_map()
    covered, by_framework = {}, {}
    for claim in tested_claims:
        if claim in cm:
            covered[claim] = cm[claim]
            for fw, ids in cm[claim].items():
                by_framework.setdefault(fw, set()).update(ids)
    return {
        "covered_claims": sorted(covered),
        "unmapped_or_untested": sorted(set(cm) - set(covered)),
        "controls_by_framework": {fw: sorted(ids) for fw, ids in by_framework.items()},
        "note": "a control counts only if mapped AND backed by a passing test",
    }
