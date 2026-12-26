# Governed battle — final record (sf-smarthardwareguard)

**Composer/judge:** a single-model composer (sandbox session) as inference, test-runner, and validator.
**Mode:** deterministic single-model composed battle — *not* the private governed stack. Every decision was
gated by the real pytest harness, a 600-iteration chaos fuzz, and the real `iaiso-layer0-governor`.
Machine-readable, hash-chained copy: `BATTLE_LEDGER.json` (`verify: true`).

## Round 1 — hostile review, four defects found and fixed

| Code | Defect | Fail-before | Fix | Test |
|---|---|---|---|---|
| SF-HWG-SEC-01 | known-good reference set wasn't authenticated | a poisoned known-good list was accepted | operator-signed reference, verified at init | `test_poisoned_reference_rejected` |
| SF-HWG-SEC-02 | challenge nonces never expired | unbounded replay window + memory growth | challenge TTL; prune issued+consumed | `test_challenge_ttl_expiry` |
| SF-HWG-SEC-03 | unavailable backend raised instead of failing closed | tpm/sev quote crashed `verify` | catch → deny `backend_unavailable` | `test_unavailable_backend_fails_closed` |
| SF-HWG-PRIV-04 | commitment not blinded (dictionary-attackable) | same measurement+principal → same commitment | per-verification salt, recorded in evidence | `test_blinded_commitment_differs_by_salt` |

## Round 2 — judge validation
- **pytest: 19/19 pass** (15 original + 4 hardening).
- **Chaos fuzz (600 iterations):** no token was ever issued for a forged, replayed, unknown-measurement, or
  rogue-AK quote; audit chain intact. *(`test_chaos_no_illegitimate_token`)*
- **Live governor spine:** valid hardware attestation → governor GRANTED; forged quote → DENIED (attestation),
  fail-closed. *(`integration_demo.py`)*

## Evidence gate (the auditor-facing output)
- Each verification emits an **in-toto/SLSA statement** with a blinded measurement commitment + reference hash,
  signed and **offline-verifiable** from public material (no source, no secrets).
- Control map ties claims to **NIST 800-53, ISO 27001 Annex A, OWASP ASVS, TORK**; coverage counts a control
  only if it is **mapped AND backed by a passing test**.
- Prototype signs with HMAC (verifier needs the shared verify key); **production uses asymmetric signatures
  (Sigstore/cosign)** so a third party verifies from the public key alone. Same bundle format either way.

## Verdict
Hardened, governor-validated prototype with offline-verifiable, standards-mapped evidence. **Not** the
private-stack certification — that needs the stack kits + a model backend and the real-systems/calibration
gates on your infrastructure. This is the clean input to that, not a substitute.
