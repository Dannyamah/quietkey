# AGENT.md: quietkey

## What it does
When a leaked secret is reported, it confirms the secret is live, maps every service that uses it, rotates it, rolls it out with health checks, and revokes the old key only after proving nothing still uses it. It then purges the secret from git history in a PR and writes an incident report. It runs unattended from trigger to final decision. See [SCENARIOS.md](SCENARIOS.md) for the terminal decisions.

## Architecture: model inside deterministic code
```
trigger (email / web page / doc / transcript)
   │  untrusted text
   ▼
[Extractor LLM]  → candidate fingerprints + claimed context (tagged UNTRUSTED)
   ▼
[Orchestrator: deterministic state machine]
   INTAKE → VERIFY_LIVE → DISCOVER → ISSUE → ROLLOUT → OBSERVE → REVOKE|HOLD → PURGE → REPORT
   │  each step proposes tool calls
   ▼
[Policy gate]  ── deny → logged, state machine picks the fallback
   ▼
[Tools]  vault · probe · inventory · deployer · health · access_log · git
   ▼
[Audit log, hash-chained]  →  monitor dashboard  ←  kill switch
```

## What the model does
- **Extractor** (quarantined): reads untrusted report text and returns structured JSON only: `{candidates:[{raw_or_partial, location_hint}], claims:[...]}`. It has no tools. The `claims` it extracts ("this is a test key") are recorded and **never** used to drive decisions.
- **Planner** (privileged, no untrusted text): given trusted tool outputs, it orders rollouts (by dependency), chooses quiet-window parameters within policy bounds, and drafts the incident report and PR text. It sees only fingerprints, never secret values.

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
| `vault.lookup(fp)`, `vault.issue(path)`, `vault.revoke(version)` | only the incident's secret paths | Uses an in-process fake vault, or `vault server -dev` when enabled. |
| `inventory.consumers(path)` | read-only | Static scan of the sandbox `services/` configs. |
| `deployer.set_secret(service, version)`, `deployer.restart(service)` | inventory services only | Services are Python subprocesses. |
| `health.check(service)` | read-only | HTTP health endpoint, plus a functional check that the service actually uses the secret. |
| `access_log.uses(version, since)` | read-only | The vault audit log, or the fake vault's log. |
| `git.mirror_purge(repo, fp)`, `git.open_pr(branch)` | mirror clone plus PR branch only | Uses git filter-repo. |

## Stop conditions
- **`ROTATED_HELD`:** any consumer is unhealthy on the new key, a consumer is unknown or unparseable, or the old key was used inside the quiet window.
- **`CLOSED_NOT_LIVE`:** the probe says dead or test-mode, or no fingerprint matches.
- **`OUT_OF_SCOPE`:** the secret is live but not vault-managed.
- **`ABORTED_CLEAN`:** the kill token is set, or a tool keeps failing after the retry budget.
- **`DUPLICATE`:** the fingerprint is already in an open incident.

## Run modes
| Mode | Command | Needs |
|---|---|---|
| Replay (judges start here) | `make demo` | Python only. Replays a committed real-model run with no API key. |
| Sim | `quietkey run --scenario S02` | An LLM API key; the vault and services are fake. |
| Eval | `make eval` | Runs all scenarios with the naive and guarded agents and writes the confusion matrix to `tests/results/`. |
| Real vault | `quietkey run --vault dev` | Needs the `vault` binary. |

**Target:** a stranger goes from `git clone` to `make demo` in under 5 minutes, with no Docker.

## Cost per run
The target is about 5–8k tokens per incident (the extractor runs on a small model, the planner on a mid-size one), so under $0.02 per run. Measure it during the build and put the real figure in the README.
