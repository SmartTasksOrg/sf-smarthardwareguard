# sf-smarthardwareguard

**Attest the hardware an agent runs on, then issue short-lived tokens — a rogue agent and a real one look identical until you check the silicon.**

```
pip install sf-smarthardwareguard      # one command · imports out of the box
```

Part of the **IAIso** family: proof of *what is actually running*, not what it claims to be.

---

## ⚠️  1 · The problem you already have

An agent presents a token and says "I'm the trusted one." A rogue copy presents the same shape of token. Software can't tell them apart — the difference is in the boot measurement, the TPM/SEV quote, the hardware root of trust, and nothing in your stack is reading it.

```
  agent A (real)  ──▶ token "trust me"  ──▶ ✓ ?
  agent B (rogue) ──▶ token "trust me"  ──▶ ✓ ?   ← identical to software
```

## 🔥  2 · The risk — named, not vague

| if this happens … | standard it maps to | un-attested |
|---|---|:--:|
| impostor / cloned agent | OWASP ASI10 Rogue Agents | ✕ trusted |
| tampered runtime image | NIST SI-7 integrity | ✕ unseen |
| stolen long-lived credential | NIST AC-12 session | ✕ replayable |
| "prove it was that machine" | EU AI Act / ISO evidence | ✕ no proof |

## ✅  3 · The solution — attest, then issue short-lived tokens

```
  hardware ──▶ Quote ──▶ verify vs ReferenceSet ──▶ issue(ttl_s=…) ──▶ 🎫 short-lived token
                                                                          │
                          every call ──▶ verify_token(secret, token, now, revocations) ─┬─ ✓ valid
                                                                                         └─ ✕ expired / revoked / wrong measurement
```

```python
from sf_smarthardwareguard import issue, verify_token, RevocationList
tok = issue(secret, principal="agent-7", measurement_commitment=commit,
            backend="tpm", ref_version=1, now=t, ttl_s=300, jti="…")   # short-lived
ok, reason = verify_token(secret, tok, now=t, revocations=RevocationList())
# ok is False on expiry, revocation, or a measurement that doesn't match the reference set
```

Multiple attestation backends (`BACKENDS`), signed evidence bundles (`sign_bundle` / `verify_bundle`), and a `coverage_report` — all **fail closed**.

## 🔌  4 · Snaps into your stack

| you have | the one line |
|---|---|
| a TPM / SEV / measured boot | `quote(...)` → `Quote` |
| known-good measurements | `ReferenceSet(...)` |
| an agent needing a credential | `issue(secret, principal=…, ttl_s=300, …)` |
| every downstream call | `verify_token(secret, tok, now, revocations)` |
| a compromised principal | `RevocationList` |
| an auditor | `verify_bundle(...)` · `coverage_report()` |

Ships with language ports so non‑Python services verify the same token, byte‑for‑byte.

## 🔬  Proof

```
 ✓ pip install sf-smarthardwareguard   imports out of the box
 ✓ real API                            HardwareGuard · Quote · issue · verify_token · ReferenceSet · RevocationList
 ✓ short-lived by default              ttl_s on every token; expiry + revocation checked on use
 ✓ fail-closed                         wrong measurement / expired / revoked → DENY
 ✓ cross-language                      conformance-vector ports verify identically outside Python
```

Satisfies OWASP ASI10 and NIST integrity controls as running code. Apache‑2.0.
