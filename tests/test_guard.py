import os, sys, random
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))
from sf_smarthardwareguard import (Quote, ReferenceSet, StubBackend, HardwareGuard, AuditLog,
                                   verify, commit, coverage_report, ALL_CLAIMS)

AK = "device-ak-key-01"; GOOD = "pcr0=aaaa,pcr7=bbbb"; RA = b"ref-authority"

def guard(ttl=300.0, t=1000.0, challenge_ttl=120.0):
    ref = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    return HardwareGuard(ref, b"tok", b"ev", RA, ref.signature(RA), AuditLog(b"aud"),
                         ttl_s=ttl, challenge_ttl_s=challenge_ttl, clock=lambda: t)

def quote(g, principal, measurement=GOOD, ak=AK, ak_id="ak01", backend="stub", tamper=False, nonce=None):
    n = nonce or g.challenge(principal)
    sig = StubBackend.sign(ak, f"{backend}|{principal}|{n}|{measurement}")
    if tamper: sig = "f" * len(sig)
    return Quote(backend, principal, n, measurement, ak_id, sig, ts=1000.0)


def test_valid_attestation_issues_token():
    g = guard(); r = g.attest(quote(g, "n1"))
    assert r["verdict"].attested and r["token"] is not None

def test_forged_signature_rejected():
    g = guard(); r = g.attest(quote(g, "n1", tamper=True))
    assert not r["verdict"].attested and r["token"] is None and r["verdict"].reason == "ak_signature_invalid"

def test_unknown_measurement_rejected():
    g = guard(); r = g.attest(quote(g, "n1", measurement="pcr0=evil"))
    assert r["verdict"].reason == "measurement_not_known_good" and r["token"] is None

def test_nonce_replay_rejected():
    g = guard(); q = quote(g, "n1")
    assert g.attest(q)["verdict"].attested          # first use ok
    assert g.attest(q)["verdict"].reason == "nonce_replayed"   # replay blocked

def test_unknown_nonce_rejected():
    g = guard()
    q = Quote("stub", "n1", "never-issued", GOOD, "ak01", StubBackend.sign(AK, f"stub|n1|never-issued|{GOOD}"))
    assert g.attest(q)["verdict"].reason == "nonce_unknown"

def test_wrong_backend_rejected():
    g = guard(); r = g.attest(quote(g, "n1", backend="sev"))
    assert r["verdict"].reason == "backend_mismatch"

def test_unknown_ak_rejected():
    g = guard(); r = g.attest(quote(g, "n1", ak="attacker-key", ak_id="rogue"))
    assert not r["verdict"].attested and r["verdict"].reason == "ak_signature_invalid"

def test_token_expiry():
    ref = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    t = [1000.0]
    g = HardwareGuard(ref, b"tok", b"ev", RA, ref.signature(RA), AuditLog(b"aud"), ttl_s=100.0, clock=lambda: t[0])
    r = g.attest(quote(g, "n1"))
    assert g.check_token(r["token"])[0] is True
    t[0] = 1200.0
    assert g.check_token(r["token"]) == (False, "expired")

def test_token_revocation():
    g = guard(); r = g.attest(quote(g, "n1"))
    assert g.check_token(r["token"])[0]
    g.revoke(r["token"].jti)
    assert g.check_token(r["token"]) == (False, "revoked")

def test_evidence_offline_verify_and_tamper():
    g = guard(); r = g.attest(quote(g, "n1"))
    ok, _ = g.verify_evidence(r["evidence"], r["verdict"].measurement_commitment)
    assert ok
    r["evidence"]["statement"]["predicate"]["verdict"] = "denied"   # tamper
    assert g.verify_evidence(r["evidence"])[0] is False

def test_commitment_hides_measurement():
    c = commit(GOOD, "n1")
    assert c != GOOD and len(c) == 32
    assert commit(GOOD, "n1") == c                 # deterministic
    assert commit(GOOD, "other") != c              # bound to principal

def test_reproducible_verdict():
    g = guard(); q = quote(g, "n1")
    v1 = verify(q, g.ref, g._issued, g._consumed).to_dict()
    v2 = verify(q, g.ref, g._issued, g._consumed).to_dict()
    assert v1 == v2

def test_coverage_only_mapped_and_tested():
    cov = coverage_report(["attested_boot", "anti_replay"])
    assert set(cov["covered_claims"]) == {"attested_boot", "anti_replay"}
    assert "short_lived_token" in cov["unmapped_or_untested"]

def test_audit_chain_and_tamper():
    g = guard(); g.attest(quote(g, "n1"))
    assert g.audit.verify() is True
    g.audit.events[0]["data"]["attested"] = False
    assert g.audit.verify() is False

def test_chaos_no_illegitimate_token():
    # fuzz: random valid/forged/replayed/unknown-measurement quotes. A token must NEVER be issued
    # for anything but a legitimate, fresh, known-good, authentic quote.
    g = guard(); rng = random.Random(0)
    used = []
    issued = 0
    for i in range(600):
        kind = rng.choice(["valid", "forged", "unknown_meas", "replay", "rogue_ak"])
        legit = False
        if kind == "valid":
            q = quote(g, f"p{i}"); legit = True
        elif kind == "forged":
            q = quote(g, f"p{i}", tamper=True)
        elif kind == "unknown_meas":
            q = quote(g, f"p{i}", measurement=f"evil{i}")
        elif kind == "rogue_ak":
            q = quote(g, f"p{i}", ak="rogue", ak_id="rogue")
        else:  # replay a previously consumed legit quote
            if not used:
                q = quote(g, f"p{i}"); legit = True
            else:
                q = rng.choice(used)
        r = g.attest(q)
        if r["token"] is not None:
            issued += 1
            assert legit, f"token issued for illegitimate quote kind={kind}"
            used.append(q)
    assert issued > 0 and g.audit.verify()


# ---- Round-1 hardening: fail-before/pass-after for the four defects ----
from sf_smarthardwareguard.guard import UntrustedReference

def test_poisoned_reference_rejected():   # SEC-01
    good = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    sig = good.signature(RA)
    poisoned = ReferenceSet("ref", 1, "stub", (GOOD, "attacker-measurement"), (("ak01", AK),))
    with pytest.raises(UntrustedReference):
        HardwareGuard(poisoned, b"tok", b"ev", RA, sig)      # old sig doesn't cover the added measurement

def test_challenge_ttl_expiry():          # SEC-02
    t = [1000.0]
    ref = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    g = HardwareGuard(ref, b"tok", b"ev", RA, ref.signature(RA), AuditLog(b"aud"),
                      challenge_ttl_s=60.0, clock=lambda: t[0])
    q = quote(g, "n1")                      # challenged at t=1000
    t[0] = 1100.0                           # 100s later, > 60s TTL
    assert g.attest(q)["verdict"].reason == "nonce_unknown"

def test_unavailable_backend_fails_closed():   # SEC-03
    ref = ReferenceSet("r", 1, "tpm", ("m",), (("ak", "k"),))
    q = Quote("tpm", "p", "n", "m", "ak", "sig")
    v = verify(q, ref, {"n"}, set())
    assert v.attested is False and v.reason == "backend_unavailable"   # no crash

def test_blinded_commitment_differs_by_salt():  # PRIV-04
    g = guard()
    r1 = g.attest(quote(g, "same-node"))
    r2 = g.attest(quote(g, "same-node"))        # same measurement+principal, different per-verify salt
    c1, c2 = r1["verdict"].measurement_commitment, r2["verdict"].measurement_commitment
    assert c1 != c2                             # blinded: not dictionary-attackable
    # the salt is in the evidence so an auditor can still recompute and verify
    assert commit(GOOD, "same-node", r1["verdict"].salt) == c1
    assert r1["evidence"]["statement"]["predicate"]["salt"] == r1["verdict"].salt
