# Incident inc-S28: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

db/main was rotated to v2, but the leaked v1 is still accepted only from 10.0.0.0/8, 127.0.0.0/8, because these consumers still depend on it: nightly-cron (used old key 8x in the last 1.5s (last 0.0s ago); not in inventory). The leaked db/main v1 was used from outside our network (203.0.113.7 (12x)): treat this as active exploitation. Those sources were refused from the moment it was fenced.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:ad08430cc46b1d09` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 8x in the last 1.5s (last 0.0s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.
- **Outside use of the leaked key:** 203.0.113.7 (12x). Refused after the fence; never counted as a consumer.

## Follow-ups
- Migrate nightly-cron to db/main v2 and list it in the inventory; `quietkey run --watch` (or a re-run) then revokes the old version without issuing another.
- Investigate what 203.0.113.7 did with db/main before the fence (vault and application logs).

_Run time 4.3s._
