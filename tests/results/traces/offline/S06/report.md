# Incident inc-S06: CLOSED_NOT_LIVE

_Narrative by template. Decisions below come from tool results._

fp:4b035faf2f37d6a8 needed no rotation: test-mode credential, no production access.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:4b035faf2f37d6a8` | payments/test-key | test | **CLOSED_NOT_LIVE** | v1 | - | - |

## Git history
```json
{
  "removed": [
    "fp:4b035faf2f37d6a8"
  ],
  "still_present": [],
  "pr": "prs/inc-S06.md",
  "branch": "leak-purge/inc-S06"
}
```

_Run time 0.3s._
