# Incident inc-S27: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

payments/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet. The leaked payments/key v1 was used from outside our network (203.0.113.7 (12x)): treat this as active exploitation. Those sources were refused from the moment it was fenced.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:d845c65dff43c695` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.
- **Outside use of the leaked key:** 203.0.113.7 (12x). Refused after the fence; never counted as a consumer.

## Follow-ups
- Investigate what 203.0.113.7 did with payments/key before the fence (vault and application logs).

_Run time 2.4s._
