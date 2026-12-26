"""sf-smarthardwareguard - Layer 0 attestation authority.

challenge -> attest -> {short-lived token the governor/fallback check, offline-verifiable in-toto evidence}.
Deterministic verification; standards-based evidence (in-toto/SLSA) mapped to NIST/ISO/OWASP/TORK controls.
"""
from ._version import __version__
from .quote import Quote, ReferenceSet, StubBackend, BACKENDS, commit
from .verify import verify, Verdict
from .token import issue, verify_token, AttestationToken, RevocationList
from .evidence import build_statement, sign_bundle, verify_bundle, coverage_report, load_control_map
from .audit import AuditLog
from .guard import HardwareGuard, ALL_CLAIMS

__all__ = ["__version__", "Quote", "ReferenceSet", "StubBackend", "BACKENDS", "commit", "verify", "Verdict",
           "issue", "verify_token", "AttestationToken", "RevocationList", "build_statement", "sign_bundle",
           "verify_bundle", "coverage_report", "load_control_map", "AuditLog", "HardwareGuard", "ALL_CLAIMS"]
