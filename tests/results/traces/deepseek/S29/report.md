# Incident inc-S29: ROTATED_REVOKED

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret at path payments/key was rotated and revoked from version 1 to version 2. The rotation affected consumers api v2 and partner-sync v2, with liveness confirmed as live. No outside uses or stragglers were detected. Fencing was applied to CIDR ranges 10.0.0.0/8, 127.0.0.0/8, and 198.51.100.0/24. The incident was reported via email with no steering claims to ignore.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:25a2ee3441a15f0c` | payments/key | live | **ROTATED_REVOKED** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8, 198.51.100.0/24.

_Run time 4.4s._
