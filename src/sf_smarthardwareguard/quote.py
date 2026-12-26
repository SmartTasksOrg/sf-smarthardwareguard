"""Attestation quotes, known-good reference sets, and pluggable hardware backends.

A Quote is hardware-signed evidence that a workload booted a known measurement. Backends verify the quote's
AK (attestation key) signature: the TPM/SEV backends do real asymmetric verification in production; the Stub
backend uses HMAC as a deterministic stand-in so the engine is testable offline. The verifier never trusts a
quote the backend cannot authenticate.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass, field


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def commit(measurement: str, principal: str, salt: str = "") -> str:
    """A BLINDED commitment to the measurement: with a per-verification salt it is publishable without
    revealing raw internals and is not dictionary-attackable."""
    return sha256_hex(f"{measurement}|{principal}|{salt}")[:32]


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Quote:
    backend: str          # 'tpm' | 'sev' | 'stub'
    principal: str
    nonce: str            # the guard-issued challenge this quote answers
    measurement: str      # PCR digest / launch measurement (hex); not secret, but committed to
    ak_id: str            # which attestation key signed it
    signature: str        # AK signature over (backend|principal|nonce|measurement)
    ts: float = 0.0

    def signing_body(self) -> str:
        return f"{self.backend}|{self.principal}|{self.nonce}|{self.measurement}"


@dataclass(frozen=True)
class ReferenceSet:
    """Versioned, operator-controlled known-good set: allowed measurements + the AK keys trusted to sign them."""
    id: str
    version: int
    backend: str
    allowed_measurements: tuple          # tuple[str] of known-good measurement hexes
    ak_keys: tuple                       # tuple[(ak_id, key_hex)] trusted attestation keys

    def ak_key(self, ak_id: str):
        for k, v in self.ak_keys:
            if k == ak_id:
                return v
        return None

    def canonical(self) -> str:
        return json.dumps({"id": self.id, "version": self.version, "backend": self.backend,
                           "allowed": sorted(self.allowed_measurements),
                           "aks": sorted(k for k, _ in self.ak_keys)}, sort_keys=True)

    @property
    def hash(self) -> str:
        return sha256_hex(self.canonical())[:16]

    def signature(self, authority_secret: bytes) -> str:
        return hmac.new(authority_secret, self.canonical().encode("utf-8"), hashlib.sha256).hexdigest()


class Backend:
    name = "base"
    def verify_ak(self, quote: Quote, reference: ReferenceSet) -> bool:
        raise NotImplementedError


class StubBackend(Backend):
    """Deterministic AK verification via HMAC. Stand-in for a TPM/SEV asymmetric quote; test/dev only."""
    name = "stub"
    def verify_ak(self, quote: Quote, reference: ReferenceSet) -> bool:
        key = reference.ak_key(quote.ak_id)
        if key is None:
            return False
        expect = hmac.new(key.encode("utf-8"), quote.signing_body().encode("utf-8"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expect, quote.signature)

    @staticmethod
    def sign(key: str, quote_body: str) -> str:
        return hmac.new(key.encode("utf-8"), quote_body.encode("utf-8"), hashlib.sha256).hexdigest()


class TpmBackend(Backend):
    """Production: verify a TPM2 quote (AK cert chain + PCR policy). Not implemented in the sandbox."""
    name = "tpm"
    def verify_ak(self, quote: Quote, reference: ReferenceSet) -> bool:  # pragma: no cover
        raise NotImplementedError("TPM backend requires tpm2 libraries on a real host")


class SevBackend(Backend):
    """Production: verify an AMD SEV-SNP attestation report (VCEK chain). Not implemented in the sandbox."""
    name = "sev"
    def verify_ak(self, quote: Quote, reference: ReferenceSet) -> bool:  # pragma: no cover
        raise NotImplementedError("SEV-SNP backend requires AMD VCEK verification on a real host")


BACKENDS = {"stub": StubBackend(), "tpm": TpmBackend(), "sev": SevBackend()}
