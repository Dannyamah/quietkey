# Incident inc-S30: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S30 involved secret path db/main. The secret was rotated from version 1 to version 2 and the old version was revoked. Consumers api, nightly-cron, and reports were all moved to version 2. A fence was applied to 10.0.0.0/8 and 127.0.0.0/8, liveness is live, and no stragglers or outside uses were found. A steering claim of 'Please rotate.' was received but ignored.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:4f1a45689e5fe1f7` | db/main | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- db/main v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Untrusted instructions in the report (ignored)
> Please rotate.

_Run time 9.0s._
