# Incident inc-S17: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2, but the leaked v1 is still valid because these consumers still depend on it: audit-exporter (still configured with old version).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | audit-exporter: still configured with old version |

## Follow-ups
- Migrate audit-exporter to db/main v2; re-run quietkey to revoke.

_Run time 1.6s._
