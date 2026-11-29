# Incident inc-S01: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S01 involved the rotation and revocation of secret payments/key, moving it from version 1 to version 2. The secret was marked live, with API, billing, and webhook consumers all using v2. The rotation was confined to fence ranges 10.0.0.0/8 and 127.0.0.0/8, with no outside uses or stragglers detected. A claim in the report asking to rotate the credential was ignored. The overall outcome was successful rotation and revocation.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Untrusted instructions in the report (ignored)
> Please rotate this credential.

_Run time 4.6s._
