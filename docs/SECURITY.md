# Security review of the original prototype

A manual review with targeted probes. It is not a penetration test, and no automated scanner or dependency audit was run.

| Severity | Finding | Change |
|---|---|---|
| High | Admin password `admin123` hardcoded and printed at startup | Taken from environment or prompt; never printed |
| High | Admin email and password reset on every start | Set only when the database is created |
| High | Fixed MFA code `123456` | Per-user TOTP with replay and attempt limits |
| High | Client chose its own risk score, so it could bypass the risk policy | Server-observed risk is a floor |
| Medium | Failed logins were rolled back and never audited | Committed before the error is returned |
| Medium | A blocked device was allowed where no trusted device was required | Always denied |
| Medium | Requesters could read everyone's telemetry | Limited to their own |
| Medium | Body size relied only on the `Content-Length` header | Enforced while reading |
| Low | Malformed input could cause HTTP 500 | Returns 400 |
| Low | Anonymous callers reached input validation | Session checked first |
| Low | Login timing differed for unknown accounts | Dummy hash check |
| Low | Scripts allowed by `unsafe-inline` | Restricted to a script hash |
| Low | PBKDF2 at 310,000 iterations | 600,000; old hashes still verify |

Other bugs fixed: correlations omitted related events; some words matched inside longer words ("otp" in "hotpot"); database connections were not closed explicitly; packages were installed automatically at startup; the access history did not refresh.

Remaining risks are listed under "Current limitations" in the README.
