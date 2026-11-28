# quietkey

**An agent that rotates leaked secrets unattended, and only revokes the old key once it has gone quiet.**

When a secret leaks, quietkey confirms it is live, maps every service that uses it, issues a new key, rolls it out with health checks, and revokes the old key only after the access log proves nothing has used it for a full quiet window. If something still depends on the old key, it keeps both valid and names the straggler instead of causing an outage.

> Status: work in progress (Agentware 2026). Built since kickoff on Nov 27, 18:00 UTC.

## Quick start
```bash
make setup   # creates .venv with Python 3.12 via uv; no Docker
make test
```

## Docs
- [docs/AGENT.md](docs/AGENT.md): architecture, tools, stop conditions, run modes
- [docs/SAFETY.md](docs/SAFETY.md): threat model, policy rules, kill switch, audit trail
- [docs/SCENARIOS.md](docs/SCENARIOS.md): ground-truth scenarios and the confusion matrix

## Layout
```
src/quietkey/
  vault.py        fake versioned vault + access log (SQLite)
  policy.py       policy gate, taint, revoke precondition (P2)
  audit.py        hash-chained audit log + verify
  killswitch.py   cancellation token / kill file
  deployer.py     sandbox service lifecycle + health checks
  sim/service.py  a sandbox service that consumes a secret
  cli.py          `quietkey` command
tests/
```
