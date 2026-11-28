# Incident inc-S15: ABORTED_CLEAN

_Narrative by template. Decisions below come from tool results._

Work on payments/key stopped before revocation: aborted by kill switch: operator pressed kill after 1 deploy(s) (scenario). The old key is still valid, so nothing is broken.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ABORTED_CLEAN** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Review the abort and re-run quietkey for payments/key.

_Run time 1.1s._
