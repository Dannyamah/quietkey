# Incident inc-S20: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2, but the leaked v1 is still valid because these consumers still depend on it: legacy (unknown consumer (config unparseable)).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | legacy: unknown consumer (config unparseable) |

## Follow-ups
- Migrate legacy to db/main v2; re-run quietkey to revoke.

_Run time 1.6s._
