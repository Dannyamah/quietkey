# Incident inc-S02: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2, but the leaked v1 is still accepted only from 10.0.0.0/8, 127.0.0.0/8, because these consumers still depend on it: nightly-cron (used old key 7x in the last 1.5s (last 0.1s ago); not in inventory).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 7x in the last 1.5s (last 0.1s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Migrate nightly-cron to db/main v2 and list it in the inventory; `quietkey run --watch` (or a re-run) then revokes the old version without issuing another.

_Run time 4.3s._
