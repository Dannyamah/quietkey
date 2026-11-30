# Incident inc-S08: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

payments/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet. fp:4f201774c45b672d needed no rotation: already revoked.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |
| `fp:4f201774c45b672d` | legacy/key | revoked | **CLOSED_NOT_LIVE** | v1 | - | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 2.2s._
