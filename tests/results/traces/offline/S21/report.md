# Incident inc-S21: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

orphan/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:40219508c5bfebaa` | orphan/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- orphan/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 2.2s._
