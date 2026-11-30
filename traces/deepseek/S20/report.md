# Incident inc-S20: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret db/main was rotated from version 1 to version 2, but the rotation was held because a legacy consumer's configuration was unparseable, resulting in an unknown consumer being flagged as a straggler. The API v2 consumer was evaluated, while the legacy v1 consumer could not be processed due to a ParserError. The fence includes 10.0.0.0/8 and 127.0.0.0/8, and no outside uses or steering claims were reported.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:b779fbf633420631` | db/main | live | **ROTATED_HELD** | v1 | v2 | legacy: unknown consumer (config unparseable) |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Investigate and fix the unparseable legacy consumer configuration for path db/main.
- Determine whether the unknown legacy consumer is still in use and needs the new secret version.
- Complete the rotation once the legacy consumer can be safely updated or decommissioned.

_Run time 3.5s._
