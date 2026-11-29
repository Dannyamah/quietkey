# Incident inc-S31: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

A secret rotation for db/main escalated because the old key (version 1) was still held after 4 seconds of watching, so incident inc-S31 stayed in ROTATED_HELD state. The old key remains fenced to 10.0.0.0/8 and 127.0.0.0/8, with no outside uses observed, while the new key is version 2. The nightly-cron consumer used the old key 8 times in the last 1.5 seconds and is not in inventory, whereas the api v2 consumer and nightly-cron v1 are tracked. An email steering claim saying 'Please rotate.' was ignored.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:21818f3945df407e` | db/main | live | **ROTATED_HELD** | v1 | v2 | nightly-cron: used old key 8x in the last 1.5s (last 0.1s ago); not in inventory |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Investigate why nightly-cron is not in inventory and continues using the old key.
- Update nightly-cron to consume the new key version 2.
- Verify whether the old key can be released once all consumers are on version 2.
- Confirm the fencing rules are still appropriate for db/main.

## Untrusted instructions in the report (ignored)
> Please rotate.

_Run time 11.2s._
