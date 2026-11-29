# Incident inc-S02: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret rotation for path db/main was completed, moving from version 1 to version 2, but the old version is being held due to a straggler. The nightly-cron consumer used the old key 7 times in the last 1.5 seconds and is not in the inventory. Consumers api and reports are on v2, while nightly-cron remains on v1. Access to the old version is fenced to 10.0.0.0/8 and 127.0.0.0/8.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 7x in the last 1.5s (last 0.2s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Identify the nightly-cron consumer and add it to the inventory.
- Investigate why nightly-cron is still using the old key and migrate it to v2.
- Remove the fence on the old version once nightly-cron has migrated.

_Run time 6.6s._
