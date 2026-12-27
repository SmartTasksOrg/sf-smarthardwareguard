"""Does this match what you're seeing?  —  sf-smarthardwareguard symptom reproduction.

    python -m pytest tests/test_symptoms.py -q
    python tests/test_symptoms.py

Reproduces the agent-identity symptoms teams report, using the real issue()/
verify_token() API. Edit ttl_s / measurement to match your own setup.
"""
import time
import sf_smarthardwareguard as h

NOW = time.time()
SECRET = b"demo-secret-not-for-prod-not-for-prod!!"[:32]


def _issue(ttl_s=300, principal="agent-7", commit="measured-boot-hash-A"):
    return h.issue(SECRET, principal=principal, measurement_commitment=commit,
                   backend="stub", ref_version=1, now=NOW, ttl_s=ttl_s, jti=f"{principal}-{ttl_s}")


def check_symptom_credential_never_expires():
    """SYMPTOM: 'our agent credentials are long-lived and keep working forever.'
    A token is valid now but rejected once its short TTL passes."""
    tok = _issue(ttl_s=300)
    assert h.verify_token(SECRET, tok, NOW, h.RevocationList())[0] is True
    ok, reason = h.verify_token(SECRET, tok, NOW + 301, h.RevocationList())
    assert ok is False and reason == "expired"
    return reason


def check_symptom_cannot_cut_off_a_compromised_agent():
    """SYMPTOM: 'we suspected an agent was compromised but could not cut it off.'
    Revoking its id rejects the token immediately, before expiry."""
    tok = _issue(ttl_s=3600)
    rl = h.RevocationList()
    rl.revoke(tok.jti)
    ok, reason = h.verify_token(SECRET, tok, NOW, rl)
    assert ok is False
    return reason


def check_symptom_cannot_tell_real_agent_from_impostor():
    """SYMPTOM: 'a real agent and an impostor look identical to our software.'
    A token forged with the wrong secret fails signature verification."""
    tok = _issue()
    ok, reason = h.verify_token(b"wrong-secret-wrong-secret-wrong!"[:32], tok, NOW, h.RevocationList())
    assert ok is False
    return reason


if __name__ == "__main__":
    print("=" * 72)
    print("sf-smarthardwareguard — do these symptoms match yours?")
    print("=" * 72)
    r1 = check_symptom_credential_never_expires()
    print("\n[1] 'Our agent credentials are long-lived and keep working forever.'")
    print(f"    UNCONTROLLED: a leaked credential works indefinitely")
    print(f"    WITH hardwareguard: same token after its TTL -> (False, {r1!r})  -> auto-expires")
    r2 = check_symptom_cannot_cut_off_a_compromised_agent()
    print("\n[2] 'We suspected an agent was compromised but could not cut it off.'")
    print(f"    WITH hardwareguard: revoke(jti) -> (False, {r2!r})  -> cut off before expiry")
    r3 = check_symptom_cannot_tell_real_agent_from_impostor()
    print("\n[3] 'A real agent and an impostor look identical to our software.'")
    print(f"    WITH hardwareguard: token not signed by the real root -> (False, {r3!r})  -> impostor rejected")
    print("\nEdit ttl_s / measurement_commitment to match your own attestation and re-run.")
    print("ALL CHECKS PASSED - demonstrated on these example inputs.")
    print("(The control fired on these cases; engineering validity, not a field-efficacy claim.)")

# --- pytest entry points (assertions live in the check_* functions above) ---
def test_symptom_credential_never_expires():
    check_symptom_credential_never_expires()
def test_symptom_cannot_cut_off_a_compromised_agent():
    check_symptom_cannot_cut_off_a_compromised_agent()
def test_symptom_cannot_tell_real_agent_from_impostor():
    check_symptom_cannot_tell_real_agent_from_impostor()
