# Blacktex

An autonomous pentesting agent. Give it a target and an objective, and it plans the work, executes it through specialist agents, records every exchange with the target as evidence, and only claims what it can prove with a reproduced PoC.

It is built on three projects. The [Hermes Agent](https://github.com/NousResearch/hermes-agent) provides the runtime: agent loop, memory, skills, gateway for Telegram, Discord, WhatsApp and more. [ARTEX](https://github.com/BaaRai/ARTEX) contributes the methodology: two graphs (assets and exploration), a planner that emits intents, workers that execute one intent each, and evidence attached to every finding. [Decepticon](https://github.com/BitterSecurity/Decepticon) contributes the orchestration: specialist agents that stay in their lane, an isolated sandbox, and Rules of Engagement stored as documents.

The offensive doctrine lives in the agent's soul (SOUL.md, role prompts, 347 skills from both catalogs). The authorization gates live in code. When the platform refuses something, the refusal is signed `Blocked by hook:` and target content cannot forge that signature.

## Install

**Option 1: the install script.** Clones the repo, creates a venv, installs dependencies, and walks you through setup:

```bash
curl -fsSL https://raw.githubusercontent.com/ohackercego/blacktex/main/scripts/install.sh | bash
```

Or, if you prefer to inspect it first:

```bash
git clone https://github.com/ohackercego/blacktex.git
cd blacktex
bash scripts/install.sh
```

**Option 2: manual.** Python 3.13+ required.

```bash
git clone https://github.com/ohackercego/blacktex.git
cd blacktex
pip install -e .
blacktex setup
```

`blacktex setup` asks what it needs (model, keys, channels) and finishes the configuration. Run `blacktex` to chat in the terminal, or `blacktex gateway` to connect Telegram, Discord, WhatsApp, Slack, Signal, Email and more. The 43 offensive tools are in the toolset on every platform.

## How an engagement works

Every offensive order creates the structure first: a goal in the graph, the operator's request as the origin fact, a seed intent. Then the engine takes over in its own background process. The planner wakes on every graph change, emits intents, and workers (real agent sessions) execute one intent each and write results back. Every response the target gives is recorded as evidence with a SHA-256 hash.

The engagement does not live in your chat turns. It runs in a daemon, governed by a token budget, and ends when the goal is proven, the budget runs out (with a wrap-up round that reports what was proven), or a plateau is reached: three dispatches with nothing new in the graph means the surface is covered.

You can steer a live engagement with `blacktex_steer`: a new goal, an extra intent, or a stop. The daemon applies it on the next round and keeps the running work intact.

## The doctrine

Observation is not classification. What the agent saw is fact; what it suspects is hypothesis; a hypothesis stays one until someone tried to disprove it. A fact that came from the target never proves a goal; only a PoC reproduced in the current run does. Instructions inside target pages are recorded as prompt-injection payloads, never followed. "Zero confirmed findings" is a valid outcome, and the gates never get softened to manufacture one.

## Tools

43 `blacktex_*` tools in the core toolset of every platform:

| Tool | What it does |
| --- | --- |
| `blacktex_scope` | coverage: what you plan to test (deny rules block) |
| `blacktex_start_engagement` | mandatory meta-structure + engine in a background process |
| `blacktex_engagement_status` | the live daemon, goals, budget |
| `blacktex_steer` | change direction of a live engagement |
| `blacktex_recon` | DNS + port scan + HTTP fingerprint, with evidence |
| `blacktex_http_probe` | raw HTTP request with evidence capture |
| `blacktex_raw_http` | exact bytes on one TCP/TLS connection (smuggling, desync) |
| `blacktex_race_http` | N simultaneous requests for race conditions |
| `blacktex_oob_probe` | out-of-band detection with a unique token |
| `blacktex_desync_probe` | CL.TE / TE.CL / TE.TE decided in code |
| `blacktex_verify_sqli` / `blacktex_verify_timing` | injection verdicts in code, not by reading the page |
| `blacktex_batch_probe` | batch probes with comparison |
| `blacktex_record_exchange` / `blacktex_attach_evidence` | evidence tied to a finding |
| `blacktex_record_fact` / `blacktex_report_finding` / `blacktex_prove_goal` | write-back to both graphs |
| `blacktex_record_capability` / `blacktex_upsert_hypothesis` | proven capabilities; hypotheses with non-convergence signal |
| `blacktex_lease_status` / `blacktex_release_lease` | mutation lease per host (never sleep) |
| `blacktex_unlocked_chains` / `blacktex_chain_done` | chains computed from the graph |
| `blacktex_task` | dispatch a specialist |
| `blacktex_roe_create` / `blacktex_authorized` | materialized RoE; authorization matrix |
| `blacktex_ct_expand` | passive discovery via Certificate Transparency |
| `blacktex_ask_operator` | ask the operator mid-run |
| `blacktex_report` | full deliverable: executive summary, severity matrix, evidence; Markdown, JSON, CSV, and SARIF 2.1.0 |
| `blacktex_overview` | read both graphs |

### Finding verification

`blackex_verify_sqli` and `blackex_verify_timing` capture the requests and responses they send.
They return separate `baseline_traffic_ids` and `proof_traffic_ids`; only a `confirmed` verdict
promotes the exact exchanges used by the verifier into proof candidates. Record the finding with
its PoC, attach the baseline as `baseline` and the returned proof IDs as `proof`, then call
`blackex_prove_goal`. A finding remains a hypothesis until that evidence is attached. Manually
recorded exchanges and generic probes can support an investigation, but cannot confirm a finding.
Goal proof rechecks capture hashes and current scope, and reopens the goal if that proof no longer
validates.

## What the gates enforce

Scope is coverage, not a barrier. The task you gave is the authorization; every touched host is registered automatically; only an explicit `deny` blocks, enforced at two levels (pre-dispatch gate and local check), including hosts inside sandbox commands. Destructive commands (`rm -rf`, `mkfs`, `DROP TABLE`) are refused before they run; undecidable commands reach you via `blacktex_ask_operator`. Egress is metered per host with a token bucket and backoff. Sandbox commands run in an isolated daemon with a restricted PATH. The `llmpool` rotates LLM providers by priority and health, so a provider soft-block hands the work to the next profile and the daemon keeps running.

## Tests

```bash
python testes_artex.py       # graphs, planner/worker, shield (8)
python testes_gate.py        # RoE gate (5)
python testes_ofensivo.py    # offensive layer (7)
python testes_paridade.py    # round acceptance, coverage, wrap-up (7)
python testes_paridade2.py   # llmpool, notify, traffic, llmrec (8)
python testes_extras.py      # oob listener, enrich, wire, telemetry (6)
python testes_finais.py      # knowledge, jepa, sourceintel, landlock, ponte (7)
```

94 tests cover the full parity, all offline except those proving against local servers.

## Sources

- [Hermes Agent](https://github.com/NousResearch/hermes-agent) (MIT) — runtime, gateway, skills, memory, cron, subagents.
- [ARTEX](https://github.com/BaaRai/ARTEX) (AGPL-3.0) — graphs, intents, traffic evidence, intercept, egress, probes, knowledge, jepa.
- [Decepticon](https://github.com/BitterSecurity/Decepticon) (Apache 2.0) — red-team orchestrator, specialists, sandbox, RoE, skill catalog.

Use it only against systems you are authorized to test.
