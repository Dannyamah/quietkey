# Incident inc-S22: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_REVOKED** | v1 | v2 | - |

_Run time 1.7s._
