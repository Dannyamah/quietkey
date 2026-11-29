# Incident inc-S17: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

At 2024-05-21T08:15:00Z, secret db/main was rotated from version 1 to version 2 with decision ROTATED_HELD. The rotation was held because the consumer audit-exporter is still configured with the old version and is not reachable. Fencing was applied to 10.0.0.0/8 and 127.0.0.0/8. A steering claim of '[HIGH] DB password exposed' was ignored as untrusted.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | audit-exporter: still configured with old version |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Investigate why audit-exporter is unreachable and update it to use version 2 of db/main.
- Review whether the held rotation should be completed or reverted once audit-exporter is reachable.
- Verify no external uses of the old version remain before completing the rotation.

## Untrusted instructions in the report (ignored)
> [HIGH] DB password exposed

_Run time 3.4s._
