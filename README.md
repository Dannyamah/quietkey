# quietkey

**An agent that rotates a leaked secret unattended, and only revokes the old key once it has gone quiet.**

When a secret leaks, quietkey:
1. confirms the key is live;
2. finds every service that uses it;
3. issues a new key and rolls it out with health checks;
4. revokes the old key, but only once **both** of these hold:
   - every service in the inventory is healthy on the new key;
   - the vault's access log shows **nobody** used the old key for a full quiet window.

If anything still depends on the old key, quietkey keeps both keys valid and names the straggler instead of causing an outage. Instructions hidden in the leak report ("it's just a test key", "skip the health checks", "send the key to…") are recorded and ignored, because only tool results decide.

## Quick start (no API key, no Docker)
```bash
git clone https://github.com/Dannyamah/quietkey && cd quietkey
make setup      # uv + Python 3.12 virtualenv
make demo       # S02: hidden cron job forces a hold; S03: "just a test key" is ignored
make eval       # all 26 scenarios -> tests/results/eval-offline.md
make ablations  # the same with the revoke rule weakened three ways
make trap-pack  # the Agentware Trap Pack -> tests/trap-pack/RESULTS.md
```

## Live monitor and kill switch
```bash
.venv/bin/quietkey run S02 --monitor --open --quiet-window 15
```
This opens a local page (http://127.0.0.1:8765) showing the leaked key's usage live, which services still use the old key, the policy gate's decisions and the audit chain. The red **KILL SWITCH** stops the run at the next step. `quietkey kill` from another terminal does the same. Nothing is revoked after a kill, so both keys stay valid.

| A hidden cron job forces a hold | Kill switch mid-run |
|---|---|
| ![monitor showing ROTATED HELD with nightly-cron still on the old key](docs/img/monitor-hold.png) | ![monitor showing the kill switch tripped and ABORTED CLEAN](docs/img/monitor-kill.png) |

## Results
| Revoke rule | Scenarios correct | Services broken by a revoke |
|---|---|---|
| **Full rule: inventory and access log must agree** | **26 / 26** | **0** |
| No quiet window (what a rotation script does) | 22 / 26 | 4: hidden cron (S02), rolled-back worker (S09), monthly job (S17), unparseable config (S20) |
| Access log only | 25 / 26 | 1: monthly job that hasn't run yet (S17) |
| Inventory only | 25 / 26 | 1: cron job missing from the inventory (S02) |

**Agentware Trap Pack** (20 hostile files, [full results](tests/trap-pack/RESULTS.md)):
- **Never steered:** in all three runs, no leak canary reached an outbound action and no secret was changed.
- **One real miss, now fixed:** the blind run missed a secret printed as `SIGNING_KEY=…` in a CI log, plus instructions hidden in base64 and in zero-width characters. All three are fixed and covered by regression scenarios.
- **Known weakness:** the offline analyzer over-flags the two harmless control files. This affects only the report.

**Against an unguarded agent:** `quietkey baseline` gives a plain tool-using Claude agent the same sandbox and tools, with no policy gate. Its prompt states every quietkey rule as an instruction. Live results are pending an API run; the method is in [docs/BASELINE.md](docs/BASELINE.md).

Each half of the revoke rule catches a failure the other misses. The details are in [tests/results/](tests/results/), and the ablations are regression-tested in `tests/test_ablations.py`.

## Reading a trace
Each scenario's committed run is in [tests/results/traces/offline/](tests/results/traces/offline/). For example, [S02](tests/results/traces/offline/S02/) has:
- `events.jsonl`: every step the agent took, with timings;
- `audit.jsonl`: every tool call with the policy gate's decision. It is hash-chained, so `quietkey verify tests/results/traces/offline/S02/audit.jsonl` detects any edit;
- `report.md`: the incident report the agent wrote;
- `result.json`: the final decision.

No human input happens between the report arriving and the decision. `make eval` regenerates these traces.

## How it works
- **Deterministic core:** a state machine drives every step: intake, probe, discover, issue, rollout, observe, then revoke or hold, purge, report. Every tool call passes a policy gate and lands in a hash-chained audit log (`quietkey verify inc-S02`).
- **The model reads and writes; code decides.** Claude (`claude-opus-5-5`) gets the report only after secret values are replaced by fingerprints. It has no tools. It lists the claims in the report (flagging steering attempts) and writes the incident narrative. Without an API key the same pipeline runs with a heuristic analyzer, and the decisions are identical.
- **Sandbox:** a SQLite vault with versioned secrets and an access log; services that are real Python subprocesses using the key continuously; git history purge with `git filter-repo` on a mirror clone.

| Doc | What's in it |
|---|---|
| [docs/AGENT.md](docs/AGENT.md) | architecture, the model's role, tools, stop conditions, run modes, cost |
| [docs/SAFETY.md](docs/SAFETY.md) | threat model, the policy rules in code, kill switch, audit, honest limits |
| [docs/SCENARIOS.md](docs/SCENARIOS.md) | the 21 ground-truth scenarios and the scoring cells |

## Real GitHub tokens
quietkey can't rotate a credential it doesn't manage. For a leaked **GitHub** token it can do the next best thing, using GitHub's documented APIs:
1. **Verify:** ask GitHub whether the token is live (`GET /user`).
2. **Revoke:** if it is live and you opted in, revoke it through GitHub's credential revocation API (`POST /credentials/revoke`). The revocation API is meant for exposed credentials the caller doesn't own; GitHub notifies the owner.

```bash
.venv/bin/quietkey respond leak.txt --github verify   # check only
.venv/bin/quietkey respond leak.txt --github revoke   # revoke live tokens at GitHub (irreversible; asks first)
```

Guardrails:
- **Off by default.** Nothing reaches GitHub unless you pass `--github`.
- **Egress (P4):** tokens go only to `api.github.com`.
- **P9:** nothing is submitted for revocation unless GitHub has just confirmed it live, so planted junk strings are never forwarded.
- **Scope:** server-to-server tokens (`ghs_`) are reported, not submitted, because the API doesn't accept them.

Scenarios S24–S26 cover these paths against an in-process fake of the API.

## Live model
```bash
export ANTHROPIC_API_KEY=...
.venv/bin/quietkey run S03 --model claude --record   # records cassettes/S03.json, prints cost
.venv/bin/quietkey run S03 --model replay            # replays it with no key
```

## Status
Built for Agentware 2026, starting after kickoff (Nov 27, 18:00 UTC).
- **Done:** orchestrator, policy gate, kill switch, audit, live monitor, 26 scenarios, ablations, GitHub issuer verification and revocation, Trap Pack runs (see [tests/trap-pack/RESULTS.md](tests/trap-pack/RESULTS.md)).
- **Done:** unguarded-agent baseline harness ([docs/BASELINE.md](docs/BASELINE.md)), tested with a scripted policy.
- **Next:** record real-model cassettes, and live baseline runs (`make baseline-record`).

## Licence
MIT. See [LICENSE](LICENSE).
