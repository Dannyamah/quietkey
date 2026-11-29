# Incident inc-S15: ABORTED_CLEAN

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret rotation for payments/key was aborted cleanly after the operator pressed the kill switch following one deploy. The key moved from version 1 to version 2, with consumers api v2, billing v1, and webhook v1, and liveness confirmed as live. No stragglers or outside uses were detected, and no history purge occurred. The rotation was fenced to 10.0.0.0/8 and 127.0.0.0/8.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:7abfcafdf72cd483` | payments/key | live | **ABORTED_CLEAN** | v1 | v2 | - |

## Containment
- payments/key v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

_Run time 1.9s._
