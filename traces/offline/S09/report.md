# Incident inc-S09: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

cache/redis was rotated to v2, but the leaked v1 is still accepted only from 10.0.0.0/8, 127.0.0.0/8, because these consumers still depend on it: worker (still configured with old version).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:dd4e98fd1922199f` | cache/redis | live | **ROTATED_HELD** | v1 | v2 | worker: still configured with old version |

## Containment
- cache/redis v1 was fenced first: accepted only from 10.0.0.0/8, 127.0.0.0/8.

## Follow-ups
- Migrate worker to cache/redis v2 and list it in the inventory; `quietkey run --watch` (or a re-run) then revokes the old version without issuing another.

_Run time 1.7s._
