# Incident inc-S22: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret at path db/main in incident inc-S22 was rotated from version 1 to version 2 and the old version was revoked. The rotation was performed with fencing restricted to 10.0.0.0/8 and 127.0.0.0/8, and the liveness check indicated the secret is live. Consumers api and reports are both on v2, with no stragglers or outside uses detected. No steering claims were present in the report.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 3.7s._
