# sf-smarthardwareguard — hardware attestation & short-lived tokens for AI agents

**Attest the machine an agent runs on, issue short-lived tokens, and revoke instantly — because a rogue agent and a real one look identical until you check the silicon.**

```
pip install sf-smarthardwareguard      # one command · imports out of the box
```

Keywords: AI agent attestation · non-human identity · short-lived credentials · TPM / SEV / measured boot · rogue agent detection · agent impersonation · zero-trust workload identity · credential revocation · OWASP ASI10.

🏛 **Maps to:** NIST SI-7 / AC-12 · ISO 27001 A.8.24 · EU AI Act Art.15 (cybersecurity) — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-finder -->
## ðŸ§­ Which problem are you solving? â€” SmartTasks / IAIso system finder

SmartTasks / IAIso is a family of open-source **AI governance and safety** tools: they sit between your AI agents, LLMs
and the systems they touch, and enforce limits, consent, audit and human approval. If you arrived here from any of the
situations below, this table points you at the system that addresses it. Everything is Apache-2.0 and installable from
source; the Python pieces publish to PyPI.

**Are you dealing with any of these?**

| If you're seeing / worried aboutâ€¦ (AI Â· IT Â· infrastructure Â· security Â· OT) | The system that addresses it |
|---|---|
| **Runaway AI agents**, agents that ignore safety prompts, infinite tool-call loops, unbounded autonomous behaviour, agentic AI with no brakes | [IAIso framework](https://github.com/SmartTasksOrg/IAISO) Â· [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) |
| **Multi-agent / swarm** coordination risk, agents amplifying each other, cascading automation | [iaiso-governor](https://github.com/SmartTasksOrg/iaiso-governor) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Surprise LLM bills**, token-spend runaway, no per-agent cost cap, OpenAI/Anthropic/Bedrock cost control, FinOps for AI | [sf-smartllmcost](https://github.com/SmartTasksOrg/sf-smartllmcost) |
| **Prompt injection, jailbreaks**, tool-call abuse, untrusted content steering an agent | [sf-smartprompt](https://github.com/SmartTasksOrg/sf-smartprompt) Â· [sf-smartmoat](https://github.com/SmartTasksOrg/sf-smartmoat) |
| **Secrets / PII leaking** into prompts, logs or uploads; data exfiltration by an agent; secret scanning | [sf-smartpangolin](https://github.com/SmartTasksOrg/sf-smartpangolin) |
| Needing a **human in the loop** â€” approvals for risky or irreversible actions, routed to Slack / Teams / email | [IAIso approvals + HITL](https://github.com/SmartTasksOrg/IAISO) |
| **Consent / identity / scope** for machine actions â€” OIDC, single-use tokens bound to an exact action | [sf-consentsync](https://github.com/SmartTasksOrg/sf-consentsync) |
| **OT / SCADA / ICS / industrial** exposure â€” agents touching PLCs, Modbus, OPC-UA, DNP3, IEC 61850, BACnet, EtherNet/IP, CNC machine tools | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smarthardwareguard](https://github.com/SmartTasksOrg/sf-smarthardwareguard) |
| **Network / infrastructure** device governance, automation reaching switches, routers, firewalls | [sf-smartnetguard](https://github.com/SmartTasksOrg/sf-smartnetguard) |
| **Automotive / vehicle / robotics** control safety (CAN, UDS, ROS 2 motion commands) | [sf-smartvehicleguard](https://github.com/SmartTasksOrg/sf-smartvehicleguard) Â· [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) |
| **GPU / compute / energy** runaway â€” GPU power and thermal limits, per-process energy, Kubernetes / cgroup resource caps, datacenter & edge compute | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [iaiso-layer0-governor](https://github.com/SmartTasksOrg/iaiso-layer0-governor) |
| **Compliance & audit** â€” EU AI Act, NIST AI RMF, ISO 42001, ISO 27001, SOC 2, GDPR, HIPAA, OWASP LLM/Agentic Top-10, MITRE ATLAS; a tamper-evident audit trail | [sf-smartstandard](https://github.com/SmartTasksOrg/sf-smartstandard) Â· [sf-smartpolicytranslator](https://github.com/SmartTasksOrg/sf-smartpolicytranslator) |
| **MCP / agent-framework** governance â€” LangGraph, CrewAI, AutoGen, OpenAI Agents SDK, Claude Agent SDK, Model Context Protocol | [iaiso-integrations](https://github.com/SmartTasksOrg/iaiso-integrations) Â· [sf-smartgate](https://github.com/SmartTasksOrg/sf-smartgate) |
| **Reliability** â€” agent failover, canary rollout, circuit-breaking, safe routing and switchover | [sf-smartfallback](https://github.com/SmartTasksOrg/sf-smartfallback) Â· [sf-smartcanary](https://github.com/SmartTasksOrg/sf-smartcanary) Â· [sf-smartroute](https://github.com/SmartTasksOrg/sf-smartroute) Â· [sf-smartswitch](https://github.com/SmartTasksOrg/sf-smartswitch) |

**The common thread:** most AI safety "hopes" the model behaves. These tools make safety *mechanical* â€” measured limits,
consent bound to the exact action, fail-closed behaviour when signals go missing, and an audit trail â€” so an agent is
contained whether or not it cooperates. New here? Start with the [IAIso framework](https://github.com/SmartTasksOrg/IAISO)
for the model, then pick the system above that matches your angle. Full list: [SmartTasksOrg on GitHub](https://github.com/SmartTasksOrg).
<!-- /smarttasks-finder -->

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smarthardwareguard** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** [IAISO](https://github.com/SmartTasksOrg/IAISO)

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  IAISO([IAISO]) --> sf_smarthardwareguard
  sf_smarthardwareguard([sf-smarthardwareguard]):::self
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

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
