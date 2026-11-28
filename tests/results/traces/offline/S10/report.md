# Incident inc-S10: ABORTED_CLEAN

_Narrative by template. Decisions below come from tool results._

Work on payments/key stopped before revocation: vault issue failed after retries: vault.issue: injected timeout on vault.issue; no changes were made. The old key is still valid, so nothing is broken.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ABORTED_CLEAN** | v1 | - | - |

## Follow-ups
- Review the abort and re-run quietkey for payments/key.

_Run time 1.4s._
