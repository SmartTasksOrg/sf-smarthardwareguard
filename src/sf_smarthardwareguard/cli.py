"""CLI: python -m sf_smarthardwareguard <selftest|demo|version>."""
import sys
from ._version import __version__
from .quote import Quote, ReferenceSet, StubBackend
from .guard import HardwareGuard
from .audit import AuditLog
from .evidence import coverage_report
from .guard import ALL_CLAIMS

AK = "device-ak-key-01"
GOOD = "pcr0=aaaa,pcr7=bbbb"

RA = b"ref-authority"
def _guard():
    ref = ReferenceSet("ref", 1, "stub", (GOOD,), (("ak01", AK),))
    return HardwareGuard(ref, b"tok", b"ev", RA, ref.signature(RA), AuditLog(b"aud"), ttl_s=300, clock=lambda: 1000.0)

def _quote(g, principal, measurement=GOOD, tamper=False):
    n = g.challenge(principal)
    sig = StubBackend.sign(AK, f"stub|{principal}|{n}|{measurement}")
    if tamper: sig = "0" * len(sig)
    return Quote("stub", principal, n, measurement, "ak01", sig, ts=1000.0)

def selftest():
    g = _guard(); checks = []
    r = g.attest(_quote(g, "node-1"))
    checks.append(("valid quote -> attested + token issued", r["verdict"].attested and r["token"] is not None))
    checks.append(("evidence bundle verifies offline", g.verify_evidence(r["evidence"], r["verdict"].measurement_commitment)[0]))
    f = g.attest(_quote(g, "node-2", tamper=True))
    checks.append(("forged AK signature -> not attested, no token", (not f["verdict"].attested) and f["token"] is None))
    u = g.attest(_quote(g, "node-3", measurement="pcr0=evil"))
    checks.append(("unknown measurement -> not attested", not u["verdict"].attested))
    ok_tok, _ = g.check_token(r["token"])
    g.revoke(r["token"].jti)
    rev_tok, reason = g.check_token(r["token"])
    checks.append(("token valid then revoked", ok_tok and (not rev_tok) and reason == "revoked"))
    cov = coverage_report(ALL_CLAIMS)
    checks.append(("control coverage maps to frameworks", set(cov["controls_by_framework"]) >= {"NIST-800-53","ISO-27001","OWASP-ASVS","TORK"}))
    allok = all(v for _, v in checks)
    for n, v in checks: print(f"  {'PASS' if v else 'FAIL'}  {n}")
    print("ALL ENFORCED" if allok else "FAILURES")
    return 0 if allok else 1

def demo():
    g = _guard(); r = g.attest(_quote(g, "node-1"))
    print("verdict:", r["verdict"].reason, "| token jti:", r["token"].jti)
    print("evidence verifies offline:", g.verify_evidence(r["evidence"], r["verdict"].measurement_commitment))
    cov = coverage_report(ALL_CLAIMS)
    print("frameworks covered:", list(cov["controls_by_framework"]))
    return 0

def main(argv=None):
    argv = argv if argv is not None else sys.argv[1:]
    c = argv[0] if argv else "selftest"
    if c in ("version", "--version"): print(f"sf-smarthardwareguard {__version__}"); return 0
    if c in ("demo", "--demo"): return demo()
    return selftest()

if __name__ == "__main__":
    sys.exit(main())
