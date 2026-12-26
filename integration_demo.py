"""LIVE spine demo: SmartHardwareGuard attests a node, issues a token, and the IAIso governor only grants
admission when the token checks out. A forged quote yields no token, so the governor is never asked -
admission fails closed on attestation.
"""
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(_HERE, "src"))
sys.path.insert(0, os.environ.get("IAISO_GOVERNOR_SRC", os.path.join(_HERE, "..", "iaiso-layer0-governor")))

from governor.adapters import NullAdapter
from governor.policy import Limits
from governor.pressure import PressureReader
from governor.governor import Governor

from sf_smarthardwareguard import Quote, ReferenceSet, StubBackend, HardwareGuard, AuditLog

AK = "device-ak-key-01"; GOOD = "pcr0=aaaa,pcr7=bbbb"; RA = b"ref-authority"


def make_guard():
    ref = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    return HardwareGuard(ref, b"tok", b"ev", RA, ref.signature(RA), AuditLog(b"aud"), clock=lambda: 1000.0)


def make_quote(g, principal, tamper=False):
    n = g.challenge(principal)
    sig = StubBackend.sign(AK, f"stub|{principal}|{n}|{GOOD}")
    if tamper:
        sig = "f" * len(sig)
    return Quote("stub", principal, n, GOOD, "ak01", sig, ts=1000.0)


def attested_admission(guard, gov, quote, principal, domain):
    r = guard.attest(quote)
    tok = r["token"]
    if tok is None:
        return "DENIED (attestation)", r["verdict"].reason, False
    ok, why = guard.check_token(tok)
    if not ok:
        return "DENIED (token)", why, False
    try:
        gov.request_environment(f"hwg:{principal}", domain)   # governor still the final authority
        return "GRANTED", "attested + governed", True
    except Exception as e:
        return "DENIED (governor)", f"{type(e).__name__}:{e}", False


def main():
    print("=== SmartHardwareGuard x iaiso-layer0-governor (live spine) ===")
    gov = Governor(NullAdapter(), Limits(), PressureReader(simulated={"cpu": 2.0, "memory": 2.0, "io": 2.0}))
    g = make_guard()

    d1, r1, ok1 = attested_admission(g, gov, make_quote(g, "node-good"), "node-good", "payments")
    print(f"\n[valid hardware quote]   -> {d1}  ({r1})")
    d2, r2, ok2 = attested_admission(g, gov, make_quote(g, "node-evil", tamper=True), "node-evil", "payments")
    print(f"[forged hardware quote]  -> {d2}  ({r2})")

    good = (ok1 is True and d1 == "GRANTED" and ok2 is False and d2 == "DENIED (attestation)")
    print("\nRESULT:", "PASS - admission is granted only with valid hardware attestation; forged fails closed"
          if good else "FAIL")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
