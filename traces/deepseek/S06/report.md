# Incident inc-S06: CLOSED_NOT_LIVE

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S06 was reported via email for a secret at path payments/test-key, fingerprint fp:4b035faf2f37d6a8. The secret was assessed as a test-mode credential with no production access, so the incident was classified as CLOSED_NOT_LIVE. No new version was issued and no consumers or outside uses were found. A history purge was performed on branch leak-purge/inc-S06, removing the offending fingerprint, and no traces remain. The related PR is prs/inc-S06.md.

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

_Run time 3.0s._
