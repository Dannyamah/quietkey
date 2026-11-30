# Incident inc-S26: OUT_OF_SCOPE

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S26 was assessed and determined to be OUT_OF_SCOPE. The credential in question, fp:fc5f017a4760424a, is a live GitHub credential that is not managed by quietkey. GitHub does not accept this token type for revocation, so quietkey cannot rotate or invalidate it automatically. No steering claims were present or ignored.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:fc5f017a4760424a` | - | live | **OUT_OF_SCOPE** | - | - | - |

## Follow-ups
- Notify the credential owner to revoke the GitHub token immediately.
- Confirm with the owner that the credential has been revoked and no unauthorized use occurred.
- Investigate how the unmanaged credential became associated with the secret-rotation system.

_Run time 1.7s._
