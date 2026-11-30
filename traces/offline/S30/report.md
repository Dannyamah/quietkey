# Incident inc-S30: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:4f1a45689e5fe1f7` | db/main | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 8.2s._
