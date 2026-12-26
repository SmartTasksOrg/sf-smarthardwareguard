"""Deterministic verification of an attestation quote. Same inputs -> same verdict, so an auditor can
recompute it independently. Four checks, each fail-closed:
  1. backend known;  2. AK signature authenticates the quote;  3. nonce was issued and not reused
  (anti-replay);  4. the measurement is in the operator's known-good set. Any failure => not attested.
"""
from __future__ import annotations

from dataclasses import dataclass, asdict

from .quote import Quote, ReferenceSet, BACKENDS, commit


@dataclass(frozen=True)
class Verdict:
    attested: bool
    reason: str
    principal: str
    backend: str
    ref_version: int
    measurement_commitment: str   # blinded hash commitment, not the raw measurement
    nonce: str
    salt: str = ""

    def to_dict(self):
        return asdict(self)


def verify(quote: Quote, reference: ReferenceSet, issued_nonces: set, consumed_nonces: set,
           salt: str = "") -> Verdict:
    """Pure, deterministic. `issued_nonces` = unexpired challenges; `consumed_nonces` = replay set. Neither
    is mutated here; the caller consumes on success. `salt` blinds the commitment (recorded in evidence)."""
    mc = commit(quote.measurement, quote.principal, salt)
    def no(reason):
        return Verdict(False, reason, quote.principal, quote.backend, reference.version, mc, quote.nonce, salt)

    if quote.backend != reference.backend or quote.backend not in BACKENDS:
        return no("backend_mismatch")
    if quote.nonce not in issued_nonces:
        return no("nonce_unknown")
    if quote.nonce in consumed_nonces:
        return no("nonce_replayed")
    try:
        ok = BACKENDS[quote.backend].verify_ak(quote, reference)
    except NotImplementedError:
        return no("backend_unavailable")        # SEC-03: fail closed, never crash
    if not ok:
        return no("ak_signature_invalid")
    if quote.measurement not in reference.allowed_measurements:
        return no("measurement_not_known_good")
    return Verdict(True, "attested", quote.principal, quote.backend, reference.version, mc, quote.nonce, salt)
