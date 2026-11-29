# Incident inc-S16: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S16 reported via email resulted in secret rotation for db/main from version 1 to version 2. The decision was ROTATED_REVOKED, with the old version revoked and the new version marked live. Consumers on API v2 and batch-job v1 were updated, and fencing was applied to 10.0.0.0/8 and 127.0.0.0/8. No stragglers or outside uses were detected.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 4.1s._
