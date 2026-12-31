# sf-smarthardwareguard — hardware attestation & short-lived tokens for AI agents

**Attest the machine an agent runs on, issue short-lived tokens, and revoke instantly — because a rogue agent and a real one look identical until you check the silicon.**

```
pip install sf-smarthardwareguard      # one command · imports out of the box
```

Keywords: AI agent attestation · non-human identity · short-lived credentials · TPM / SEV / measured boot · rogue agent detection · agent impersonation · zero-trust workload identity · credential revocation · OWASP ASI10.

🏛 **Maps to:** NIST SI-7 / AC-12 · ISO 27001 A.8.24 · EU AI Act Art.15 (cybersecurity) — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

## 🔎 Symptoms you may be seeing

- You **can't tell a real agent from an impostor** — both present the same kind of token.
- Agent **credentials are long-lived** and keep working long after they should.
- You **suspected an agent was compromised but couldn't cut it off**.
- You **can't prove which machine** actually ran a workload.
- **Non-human identity is sprawling** and nothing ties a credential to the real runtime.

## 👥 Who this is for

IAM / workload-identity teams · platform security and zero-trust · anyone running agents on shared or untrusted hosts who needs provable provenance.

## ⚠️  The problem

An agent presents a token: "I'm the trusted one." A rogue copy presents the same shape of token. Software can't tell them apart — the difference is in the boot measurement and the hardware root of trust, and nothing is reading it.

```
  agent A (real)  ──▶ token "trust me" ──▶ ✓ ?
  agent B (rogue) ──▶ token "trust me" ──▶ ✓ ?   ← identical to software
```

## 🔥  The risk

| if this happens … | standard | un-attested |
|---|---|:--:|
| impostor / cloned agent | OWASP ASI10 Rogue Agents | ✕ trusted |
| tampered runtime image | NIST SI-7 integrity | ✕ unseen |
| stolen long-lived credential | NIST AC-12 session | ✕ replayable |
| "prove it was that machine" | EU AI Act / ISO evidence | ✕ no proof |

## ✅  The solution — attest, then issue short-lived tokens

```
  hardware ──▶ Quote ──▶ verify vs ReferenceSet ──▶ issue(ttl_s=300) ──▶ 🎫 short-lived token
                                                                          │
                     every call ──▶ verify_token(secret, token, now, revocations) ─┬─ ✓ ok
                                                                                     └─ ✕ expired / revoked / bad_signature
```

```python
from sf_smarthardwareguard import issue, verify_token, RevocationList
tok = issue(secret, principal="agent-7", measurement_commitment=commit,
            backend="tpm", ref_version=1, now=t, ttl_s=300, jti="…")
ok, reason = verify_token(secret, tok, now=t, revocations=RevocationList())
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| a TPM / SEV / measured boot | `quote(...)` → `Quote` |
| known-good measurements | `ReferenceSet(...)` |
| an agent needing a credential | `issue(secret, principal=…, ttl_s=300, …)` |
| every downstream call | `verify_token(secret, tok, now, revocations)` |
| a compromised principal | `RevocationList().revoke(jti)` |

Ships with language ports so non-Python services verify the same token, byte-for-byte.

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ pip install sf-smarthardwareguard   imports out of the box
 ✓ short-lived by default              ttl_s on every token; expiry + revocation checked on use
 ✓ fail-closed                         expired / revoked / bad_signature → DENY
 ✓ symptom tests pass                  real issue()/verify_token() on the exact failures above
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| what the attested agent may do | **sf-smartdelegate** |
| fleet-wide consent on top | **sf-consentsync** |
| gate / kill the action | **sf-smartgate** |
| enforce caps outside the agent | **iaiso-layer0-governor** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Implements the OWASP ASI10 and NIST integrity controls control as running code; closing that threat is a stack property (see the stack section above), given the egress/hypervisor anchors you run. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
