# Architecture

Everything is in `CloudShield.py`, in this order:

| Part | Main functions |
|---|---|
| Configuration and database | `env`, `conn`, `init_db` |
| Passwords and MFA | `password_hash`, `totp_code`, `verify_otp` |
| Detection | `url_features`, `email_features`, `network_features`, `apply_rules` |
| Correlation | `correlations` |
| Web API | `protect` (middleware), `auth`, route handlers |
| Zero Trust | `observed_risk`, `decision`, `POST /api/access` |
| Web page | `HTML` string |
| Tests and command line | `selftest`, `account_command`, `main` |

## Data

SQLite tables: `users`, `sessions`, `devices`, `resources`, `policies`, `rules`, `telemetry`, `analyses`, `incidents`, `incident_evidence`, `incident_timeline`, `decisions`, `audit`, `settings`.

## Scoring

Each enabled rule that matches adds its points; the total is capped at 100. Severity: Low below 30, Medium 30–59, High 60–79, Critical 80 and above.

## Access decision order

1. No enabled policy: `DENY`
2. Risk above the policy maximum: `DENY`
3. Role too low: `DENY`
4. Unknown device, or blocked device: `DENY`
5. Trusted device required and none selected: `DENY`; device untrusted: `VERIFY`
6. MFA required and no valid code: `VERIFY`
7. Otherwise: `ALLOW`

Effective risk is the higher of the value sent by the client and the value observed by the server.

## Roles

| Role | Can |
|---|---|
| requester | view own telemetry, devices and decisions; request resources |
| analyst | the above, plus view all telemetry, analyze, correlate, manage incidents |
| admin | the above, plus users, devices, policies, rules, integrations, audit log |
