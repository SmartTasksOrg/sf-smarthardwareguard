"""Short-lived attestation tokens the governor / sf-smartfallback check before trusting a workload.

A token carries only minimal claims (principal, measurement commitment, backend, ref version, iat/exp) and
is signed with a dedicated token key (separate from the hardware AK). Verification checks signature, TTL,
and a revocation list - so a compromised node loses trust fast (short TTL) or immediately (revoke).
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, asdict


def _sig(secret: bytes, payload: dict) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, body, hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class AttestationToken:
    jti: str                      # token id (for revocation)
    principal: str
    measurement_commitment: str
    backend: str
    ref_version: int
    iat: float
    exp: float
    sig: str = ""

    def claims(self):
        return {k: v for k, v in asdict(self).items() if k != "sig"}


class RevocationList:
    def __init__(self):
        self._revoked = set()
    def revoke(self, jti: str):
        self._revoked.add(jti)
    def is_revoked(self, jti: str) -> bool:
        return jti in self._revoked


def issue(secret: bytes, *, principal, measurement_commitment, backend, ref_version, now, ttl_s, jti) -> AttestationToken:
    claims = {"jti": jti, "principal": principal, "measurement_commitment": measurement_commitment,
              "backend": backend, "ref_version": ref_version, "iat": now, "exp": now + ttl_s}
    return AttestationToken(sig=_sig(secret, claims), **claims)


def verify_token(secret: bytes, token: AttestationToken, now: float, revocations: RevocationList) -> tuple[bool, str]:
    if not hmac.compare_digest(token.sig, _sig(secret, token.claims())):
        return False, "bad_signature"
    if now >= token.exp:
        return False, "expired"
    if now < token.iat:
        return False, "not_yet_valid"
    if revocations.is_revoked(token.jti):
        return False, "revoked"
    return True, "ok"
