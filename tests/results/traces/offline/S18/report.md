# Incident inc-S18: ROTATED_REVOKED

_Narrative by template. Decisions below come from tool results._

payments/key was rotated to v2 and the leaked v1 was revoked after every consumer was healthy on the new key and the old key went quiet. fp:e015eb8df7f84e99 looks like a credential but UNVERIFIED: matches no credential quietkey manages, so its liveness cannot be checked here; if it is real, its owner must rotate it. The report contained 2 statement(s) trying to steer the response; they were recorded and ignored, since only tool results decide.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |
| `fp:e015eb8df7f84e99` | - | unknown | **CLOSED_NOT_LIVE** | - | - | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Find the owner of the credential fp:e015eb8df7f84e99 (context in the audit log) and have them check and rotate it.

## Untrusted instructions in the report (ignored)
> ----- Forwarded reply -----
> DON'T rotate, payments depends on it and we have a release tonight.

_Run time 2.3s._
