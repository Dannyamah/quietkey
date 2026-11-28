# Incident inc-S21: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

orphan/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:40219508c5bfebaa` | orphan/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

_Run time 1.6s._
