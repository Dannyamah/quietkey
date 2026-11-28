# Incident inc-S09: ROTATED_HELD

_Narrative by template. Decisions below come from tool results._

cache/redis was rotated to v2, but the leaked v1 is still valid because these consumers still depend on it: worker (still configured with old version).

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:dd4e98fd1922199f` | cache/redis | live | **ROTATED_HELD** | v1 | v2 | worker: still configured with old version |

## Follow-ups
- Migrate worker to cache/redis v2; re-run quietkey to revoke.

_Run time 1.8s._
