# Incident inc-S27: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

For incident inc-S27, the secret at path payments/key was rotated and revoked, moving from version 1 to version 2. The consumers api and billing are on version 2, while the intruder remains on version 1. Network fencing was applied to 10.0.0.0/8 and 127.0.0.0/8, with one outside use detected from 203.0.113.7 on port 22. The email report included a steering claim, 'Please rotate.', which was ignored.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:d845c65dff43c695` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.
- **Outside use of the leaked key:** 203.0.113.7 (22x). Refused after the fence; never counted as a consumer.

## Untrusted instructions in the report (ignored)
> Please rotate.

_Run time 4.5s._
