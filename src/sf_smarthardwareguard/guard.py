"""The SmartHardwareGuard service: challenge -> attest -> {verdict, short-lived token, signed evidence}.

Hardened (battle round 1):
  * SEC-01: the known-good ReferenceSet must be authenticated (operator-signed) before it is trusted;
  * SEC-02: challenges carry a TTL - expired nonces are pruned and rejected (bounded replay window + memory);
  * SEC-03: an unavailable backend fails closed (handled in verify, never crashes);
  * PRIV-04: each verdict's commitment is blinded with a per-verification salt (recorded in the evidence).

One deterministic verify path, two outputs: a runtime token and an offline-verifiable in-toto bundle.
Fail-closed: an unauthenticated, replayed, stale, unknown-measurement, or unavailable-backend quote => no token.
"""
from __future__ import annotations

import hmac
import secrets
import time

from .quote import Quote, ReferenceSet
from .verify import verify, Verdict
from .token import issue, verify_token, AttestationToken, RevocationList
from .evidence import build_statement, sign_bundle, verify_bundle

ALL_CLAIMS = ["attested_boot", "known_good_measurement", "anti_replay", "short_lived_token",
              "revocation", "reproducible_verdict", "signed_evidence"]


class UntrustedReference(Exception):
    pass


class HardwareGuard:
    def __init__(self, reference: ReferenceSet, token_secret: bytes, evidence_secret: bytes,
                 ref_authority_secret: bytes, ref_sig: str, audit=None, ttl_s: float = 300.0,
                 challenge_ttl_s: float = 120.0, clock=time.time):
        # SEC-01: refuse to run on a reference that isn't operator-authenticated
        if not hmac.compare_digest(ref_sig, reference.signature(ref_authority_secret)):
            raise UntrustedReference("reference set signature invalid - refusing to trust known-good list")
        self.ref = reference
        self.token_secret = token_secret
        self.evidence_secret = evidence_secret
        self.audit = audit
        self.ttl_s = ttl_s
        self.challenge_ttl_s = challenge_ttl_s
        self.clock = clock
        self.revocations = RevocationList()
        self._issued: dict = {}     # nonce -> issue_ts
        self._consumed: dict = {}   # nonce -> consume_ts (for replay detection within the TTL window)
        self._ctr = 0

    def challenge(self, principal: str) -> str:
        n = secrets.token_hex(8)
        self._issued[n] = self.clock()
        return n

    def _live_nonces(self, now: float) -> set:
        # SEC-02: prune expired challenges and expired replay records, keep both bounded
        for store in (self._issued, self._consumed):
            for n in [n for n, ts in store.items() if now - ts > self.challenge_ttl_s]:
                del store[n]
        return set(self._issued)

    def attest(self, quote: Quote) -> dict:
        now = self.clock()
        cid = secrets.token_hex(6)
        salt = secrets.token_hex(8)                      # PRIV-04: blind the commitment
        live = self._live_nonces(now)
        v = verify(quote, self.ref, live, set(self._consumed), salt=salt)
        if self.audit:
            self.audit.append("verify", cid, {"principal": quote.principal, "attested": v.attested,
                                              "reason": v.reason}, now)
        if not v.attested:
            ev = sign_bundle(self.evidence_secret, build_statement(v, [], now=now, ref_hash=self.ref.hash))
            return {"verdict": v, "token": None, "evidence": ev}
        self._consumed[quote.nonce] = now      # keep for replay detection; pruned by TTL
        self._ctr += 1
        jti = f"hwg-{self._ctr}"
        tok = issue(self.token_secret, principal=v.principal, measurement_commitment=v.measurement_commitment,
                    backend=v.backend, ref_version=v.ref_version, now=now, ttl_s=self.ttl_s, jti=jti)
        ev = sign_bundle(self.evidence_secret, build_statement(v, ALL_CLAIMS, now=now, ref_hash=self.ref.hash))
        if self.audit:
            self.audit.append("token_issued", cid, {"jti": jti, "principal": v.principal}, now)
        return {"verdict": v, "token": tok, "evidence": ev}

    def check_token(self, token: AttestationToken) -> tuple[bool, str]:
        return verify_token(self.token_secret, token, self.clock(), self.revocations)

    def revoke(self, jti: str):
        self.revocations.revoke(jti)
        if self.audit:
            self.audit.append("revoked", jti, {"jti": jti}, self.clock())

    def verify_evidence(self, bundle: dict, expected_commitment: str | None = None):
        return verify_bundle(self.evidence_secret, bundle, expected_commitment)
