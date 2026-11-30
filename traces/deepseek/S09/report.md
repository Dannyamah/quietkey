# Incident inc-S09: ROTATED_HELD

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Secret rotation for path cache/redis is incident inc-S09. The rotation was held: new version 2 was rolled back to version 1 because the worker failed health checks on v2, while the API consumer remained healthy. Worker is a straggler still configured with the old version. The decision is ROTATED_HELD with liveness live.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:dd4e98fd1922199f` | cache/redis | live | **ROTATED_HELD** | v1 | v2 | worker: still configured with old version |

## Containment
- cache/redis v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Investigate why worker failed health checks on version 2
- Reconfigure worker to use the new secret version
- Retry rotation after worker health is confirmed

_Run time 2.9s._
