# Incident inc-S28: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret at path db/main was rotated from version 1 to version 2, but the rotation was held due to stragglers. The nightly-cron consumer used the old key 8 times in the last 1.5 seconds and is not in the inventory, while outside use was observed from 203.0.113.7 on port 21. The new version is live and the fence covers 10.0.0.0/8 and 127.0.0.0/8. No steering claims were present in the report.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:ad08430cc46b1d09` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 8x in the last 1.5s (last 0.0s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.
- **Outside use of the leaked key:** 203.0.113.7 (21x). Refused after the fence; never counted as a consumer.

## Follow-ups
- Investigate nightly-cron consumer using old key and add it to inventory.
- Review outside usage from 203.0.113.7 on port 21 for unauthorized access.
- Confirm all consumers have migrated to v2 before finalizing rotation.

_Run time 6.1s._
