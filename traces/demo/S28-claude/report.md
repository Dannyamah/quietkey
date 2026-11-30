# Incident inc-S28: ROTATED_HELD

_Narrative by claude-opus-5-5. Decisions below come from tool results._

Incident inc-S28 concerned the live secret at db/main (fingerprint fp:ad08430cc46b1d09). It was rotated from version 1 to version 2, but the result is ROTATED_HELD, which means the old version was not retired. Consumers api and reports are on v2. Two consumers are still on v1: nightly-cron, which used the old key 74 times in the last 15.0s (most recently 0.1s ago) and is not in the inventory, and a consumer labelled intruder. The old key was also used 97 times from 203.0.113.7, which is outside the fence of 10.0.0.0/8 and 127.0.0.0/8. The report came in through a web page, no steering claims were flagged, and no history purge was performed.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:ad08430cc46b1d09` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 74x in the last 15.0s (last 0.1s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.
- **Outside use of the leaked key:** 203.0.113.7 (97x). Refused after the fence; never counted as a consumer.

## Follow-ups
- Investigate the 97 uses of the db/main v1 key from 203.0.113.7, which is outside the fence, and the consumer labelled 'intruder'. Treat these as possible unauthorized access.
- Identify the owner of nightly-cron, move it to db/main v2, and add it to the inventory.
- Revoke db/main v1 once the legitimate stragglers are migrated, and decide whether to revoke it sooner because of the outside use.
- Decide whether a history purge is needed, since none was performed (history_purge is null).

_Run time 41.5s._
