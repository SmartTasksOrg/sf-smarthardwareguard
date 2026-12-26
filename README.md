<!-- part of the Smart* family -->
# sf-smarthardwareguard

**Layer 0 attestation authority.** `challenge → attest → { short-lived token the governor/fallback check, offline-verifiable in-toto evidence }`.

SmartHardwareGuard turns "attested" from a trusted boolean into **hardware-backed, independently verifiable evidence**. It verifies measured-boot / TPM / SEV-SNP quotes, issues short-lived principal-bound tokens the IAIso governor checks on admission, and emits standards-based attestation bundles an auditor can verify offline — no source, no secrets.

## Guarantees (each is a test; chaos-fuzzed over 600 iterations)
- **Authentic quotes only** — AK signature, issued+unexpired nonce (anti-replay), known-good measurement. Any failure → no token.
- **Trusted known-good** — the reference set is operator-signed; a poisoned list is refused.
- **Fail-closed** — an unavailable backend denies, never crashes.
- **Blinded commitment** — per-verification salt; the evidence proves the measurement without a dictionary attack.
- **Short TTL + revocation** — a compromised node loses trust fast or immediately.
- **Offline-verifiable evidence** — in-toto/SLSA bundle, signed, mapped to NIST 800-53 / ISO 27001 / OWASP ASVS / TORK. Coverage counts only mapped **and tested** controls.

## Quickstart
```bash
pip install sf-smarthardwareguard
sf-smarthardwareguard selftest     # ALL ENFORCED
sf-smarthardwareguard demo
```

## Spine
SmartHardwareGuard issues the attestation the **iaiso-layer0-governor** gates admission on and that
**sf-smartfallback** uses for target eligibility. See `integration_demo.py`. Apache-2.0.
