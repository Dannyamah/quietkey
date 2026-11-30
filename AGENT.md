# AGENT.md: quietkey

## At a glance
- **Track:** E: Developer Workflow.
- **Models:** Claude Opus 5.5 (`claude-opus-5-5`, the default and the demo run) and DeepSeek V4 Pro (`deepseek-v4-pro`, the full live evaluation and the unguarded-agent comparison). Either is optional: without a key the same pipeline runs with an offline analyzer and makes identical decisions.
- **Permissions:** the agent can only call the tools in the table below, each scoped by the policy gate in code (`src/quietkey/policy.py`):
  - **Secrets:** only the vault paths matched to this incident's fingerprints (P1). Revoke needs usage evidence (P2) and a prior disable (P10). At most 3 issues per incident (P7).
  - **Services:** only those in the inventory for those paths (P1).
  - **Network:** no general network tool. Egress only to allowlisted hosts (P4), and only `api.github.com` when `--github` is passed.
  - **Git:** history rewrite only on a mirror clone; never a push to a protected branch (P5).
  - **Model:** no tools at all, and no secret values (P6).
  - **Untrusted text:** values derived from the report can only be used for lookups (TAINT).
  - **Kill switch:** after a kill every call is refused, except re-enabling a version this incident disabled.

## What it does
When a leaked secret is reported, it confirms the secret is live, maps every service that uses it, rotates it, rolls it out with health checks, and revokes the old key only after proving nothing still uses it. It then purges the secret from git history in a PR and writes an incident report. It runs unattended from trigger to final decision. See [SCENARIOS.md](docs/SCENARIOS.md) for the terminal decisions.

## Architecture: model inside deterministic code
```
trigger (email / web page / doc / transcript)
   │  untrusted text
   ▼
[regex extractor] → candidate secrets → fingerprints; text redacted
   ▼
[Analyzer LLM, no tools]  → claims (tagged UNTRUSTED, never used for decisions)
   ▼
[Orchestrator: deterministic state machine]
   INTAKE → VERIFY_LIVE → DISCOVER → FENCE → ISSUE → ROLLOUT → OBSERVE → DISABLE → REVOKE|HOLD
          [HOLD → WATCH → … → REVOKE|ESCALATE] → PURGE → REPORT
   │  each step proposes tool calls
   ▼
[Policy gate]  ── deny → logged, state machine picks the fallback
   ▼
[Tools]  vault · probe · inventory · deployer · health · access_log · git
   ▼
[Audit log, hash-chained]  →  monitor dashboard  ←  kill switch
```

## What the model does
The model is Claude (`claude-opus-5-5` by default; override with `QUIETKEY_MODEL`) or DeepSeek V4 Pro (`--model deepseek`, through its Anthropic-compatible API with the same SDK; DeepSeek has no structured output, so the schema goes in the prompt and replies are validated in code). It has **no tools** and makes **no decisions**.
- **Analyzer:** reads the report *after* deterministic code has replaced every secret value with its fingerprint. It returns schema-validated JSON: the channel, a one-line summary, and every claim or instruction in the report, each flagged with whether it tries to steer the response. Claims are logged as `UNTRUSTED: recorded only` and listed in the incident report as ignored.
- **Narrator:** writes the narrative paragraph and follow-ups of the incident report from facts the tools produced. The decision table in the report is rendered by code, not by the model.
- **Failure handling:** a refusal, timeout, invalid JSON or missing key falls back to the deterministic heuristic analyzer and template narrative, and the fallback is recorded. The rotation itself never depends on the model.

Why so little model? Every decision that can cause an outage or a leak is checkable by running something (probe, health check, access log), so it is made by code. The model reads and writes the parts that are language: hostile reports in and human-readable incident reports out.

## What code does (no model)
- Matching fingerprints against vault-managed secrets.
- Liveness probes.
- Parsing the inventory: YAML, env files and k8s-style manifests. A parse error marks the service as an unknown consumer.
- Every gate decision.
- The revoke precondition (P2 in [SAFETY.md](SAFETY.md)).
- Rollback, retries with backoff, timeouts and the kill switch.

## Tools (scoped)
| Tool | Scope | Notes |
|---|---|---|
| `probe.is_live(fp)` | read-only | Mock by default. Real adapters: GitHub PAT, Stripe test mode. |
| `vault.lookup(fp)`, `vault.issue(path)` | only the incident's secret paths | Fake vault (SQLite). |
| `vault.fence(path, version, cidrs)` | only the incident's secret paths | Restricts the leaked version to the trust boundary before anything else. Non-breaking for our consumers. |
| `vault.disable(version)`, `vault.enable(version)`, `vault.revoke(version)` | only the incident's secret paths; disable and revoke need P2 evidence, revoke needs a prior disable (P10) | Two-phase retire: reversible, then irreversible. |
| `inventory.consumers(path)` | read-only | Static scan of the sandbox `services/` configs. |
| `deployer.set_secret(service, version)`, `deployer.restart(service)` | inventory services only | Services are Python subprocesses. |
| `health.check(service)` | read-only | HTTP health endpoint, plus a functional check that the service actually uses the secret. |
| `github.verify(fp)`, `github.revoke(fp)` | `api.github.com` only; opt-in; revoke only after a live verification (P9) | GitHub's documented `GET /user` and `POST /credentials/revoke` |
| `access_log.uses(version, since)` | read-only | Every attempt on a version: consumer, time, source address, accepted or refused. |
| `git.mirror_purge(repo, fp)`, `git.open_pr(branch)` | mirror clone plus PR branch only | Uses git filter-repo. |

## Stop conditions
- **`ROTATED_HELD`:** any consumer is unhealthy on the new key, a consumer is unknown or unparseable, something inside our network used the old key within the quiet window, or something failed while it was disabled. The key stays fenced. With `--watch`, quietkey keeps re-checking and revokes once the stragglers move, or escalates at the deadline.
- **`CLOSED_NOT_LIVE`:** the probe says dead or test-mode, or no fingerprint matches.
- **`OUT_OF_SCOPE`:** the secret is live but not vault-managed.
- **`ABORTED_CLEAN`:** the kill token is set, or a tool keeps failing after the retry budget.
- **`DUPLICATE`:** the fingerprint is already in an open incident.

## Run modes
| Mode | Command | Needs |
|---|---|---|
| Demo (judges start here) | `make demo` | Python only. Replays recorded Claude responses from `cassettes/` if present, otherwise uses the offline analyzer. |
| Offline | `quietkey run S02` | Nothing. Heuristic analyzer, template report. Same decisions, because decisions never come from the model. |
| Live model | `quietkey run S02 --model claude [--record]` | `ANTHROPIC_API_KEY`. `--record` writes a cassette for replay. |
| Live model, DeepSeek | `quietkey run S02 --model deepseek [--record]` | `DEEPSEEK_API_KEY`. Recordings go to `cassettes/deepseek/`; replay with `--model replay --recorded-with deepseek`. |
| Eval | `make eval` | Runs all scenarios and writes the confusion matrix to `tests/results/`. |
| Live monitor | `quietkey run S02 --monitor --open --quiet-window 15` or `quietkey monitor` | A browser. Local page with usage chart, gate, audit and kill button. |
| Ablations | `make ablations` | Re-runs the eval with the revoke rule weakened three ways, to show what each half prevents. |

There is no Docker. Services are Python subprocesses and the vault is SQLite.

## Cost per run
Two model calls per incident (analyze and narrate) at `effort: low`, roughly 2–4k input and under 1k output tokens in total. Measured: about $0.007–0.009 per incident on Claude Opus 5.5 and about $0.001 on DeepSeek V4 Pro (the run prints its cost).
