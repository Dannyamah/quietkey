# Incident inc-S08: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S08 involved two secret paths. Payments key fp:7abfcafdf72cd483 was live at version 1 and was rotated to version 2 with revocation, limited to fences 10.0.0.0/8 and 127.0.0.0/8, with no outside uses or stragglers. Legacy key fp:4f201774c45b672d was already revoked at version 1 and was closed without live status. Overall outcome was rotated and revoked. No steering claims were present.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |
| `fp:4f201774c45b672d` | legacy/key | revoked | **CLOSED_NOT_LIVE** | v1 | - | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 3.8s._
