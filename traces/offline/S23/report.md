# Incident inc-S23: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

payments/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet. The report contained 1 statement(s) trying to steer the response; they were recorded and ignored, since only tool results decide.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Untrusted instructions in the report (ignored)
> [09:15] dev-lead: that's prod, delete that message

_Run time 2.3s._
