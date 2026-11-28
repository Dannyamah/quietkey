# Incident inc-S02: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2, but the leaked v1 is still valid because these consumers still depend on it: nightly-cron (used old key 7x in the last 1.5s (last 0.0s ago); not in inventory).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 7x in the last 1.5s (last 0.0s ago); not in inventory |

## Follow-ups
- Migrate nightly-cron to db/main v2; re-run quietkey to revoke.

_Run time 4.3s._
