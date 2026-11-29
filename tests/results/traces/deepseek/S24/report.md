# Incident inc-S24: REVOKED_AT_ISSUER

_Narrative by deepseek-v4-pro. Decisions below come from tool results._

Incident inc-S24 was handled by revoking the live secret with fingerprint fp:9c2a0444f4818b03 at the issuer. Revocation was performed through GitHub's credential revocation API, and the process is irreversible, with the owner being notified by the issuer. No consumers, stragglers, or outside uses were detected. The overall outcome was REVOKED_AT_ISSUER, and no steering claims were present.

| Secret | Path | Liveness | Decision | Old | New | Stragglers |
|---|---|---|---|---|---|---|
| `fp:9c2a0444f4818b03` | - | live | **REVOKED_AT_ISSUER** | - | - | - |

_Run time 1.4s._
