# CloudShield AI

A lightweight, explainable cybersecurity platform implementing multi-signal threat detection, risk scoring, incident management, and Zero Trust access control.

It is a single-file **local educational prototype**, not a production security product. Detection is entirely rule-based: there is no machine-learning model or LLM, despite the "AI" in the name.

## Problem statement

Phishing links, deceptive email and unusual network connections are often examined separately, and an alert score without reasons is hard to learn from. CloudShield AI shows, on one machine, how those signals can be scored with visible rules, correlated, investigated as incidents and used in access decisions.

## Key features

- **URL, email and network analyzers** with a 0–100 score and the rules that produced it. Submitted URLs are never visited. Network records can be uploaded as CSV or JSON (up to 500).
- **Correlation** of different event types sharing a domain, IP, user or device within 24 hours.
- **Incident management:** create, attach evidence, assign, change status and severity, mark false positive, keep a timeline.
- **Zero Trust access:** role, registered device posture, TOTP code and risk produce `ALLOW`, `VERIFY` or `DENY`. Protected content is returned only on `ALLOW`.
- **Administration:** users, devices, access policies, detection rules.
- **Audit log** with a SHA-256 hash chain and triggers that reject updates and deletes.
- **Optional lookups** against VirusTotal and AbuseIPDB.

It only records decisions about its own demo resources. It does not block traffic, devices or accounts.

## Technology stack

Python 3.10+, FastAPI, Uvicorn, python-dotenv, SQLite, and an embedded HTML/CSS/JavaScript page with no front-end build step.

## Architecture overview

```
Browser (embedded single page)
        |  JSON over HTTP, localhost only
FastAPI app: session, CSRF, origin and role checks
        |
        +-- Analyzers -> rule engine -> telemetry -> correlation
        +-- Incidents
        +-- Policy decision (role, device, TOTP, risk)
        |
      SQLite  (+ hash-chained audit log)
```

More detail: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Installation

```bash
git clone <your-repository-url> CloudShield-AI
cd CloudShield-AI
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

## Configuration

Copy `.env.example` to `.env`, or set environment variables. All are optional except that a new database needs an administrator password (from the variable, or typed at the prompt).

| Variable | Purpose | Default |
|---|---|---|
| `CLOUDSHIELD_ADMIN_EMAIL` | First administrator's email | `admin@cloudshield.local` |
| `CLOUDSHIELD_ADMIN_PASSWORD` | First administrator's password, at least 12 characters | prompt |
| `CLOUDSHIELD_ADMIN_TOTP_SECRET` | Pre-set base32 MFA secret | none |
| `CLOUDSHIELD_DB` | Database path (relative to the project folder) | `CloudShield.sqlite3` |
| `CLOUDSHIELD_PORT` | Local port; `0` picks a free one | `0` (`.env.example` sets `8000`) |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Enable lookups | disabled |

The administrator variables are read only when the database is created. After that, use:

```bash
python CloudShield.py --set-password EMAIL   # change or reset a password
python CloudShield.py --setup-mfa EMAIL      # create or replace an authenticator secret
```

## How to run

```bash
python CloudShield.py               # add --no-browser to skip opening one
```

Sign in with your administrator email and password. To try the Demo Vault:

1. Run `python CloudShield.py --setup-mfa admin@cloudshield.local` and add the secret to an authenticator app (manual entry, time-based).
2. Open **Zero Trust Access**, choose **Demo Vault** and **Admin laptop**, and enter the current code.

Each code works once; wait for the next one before another `ALLOW`. The seeded analyst and requester accounts have random passwords, so use `--set-password` before signing in as them.

**Upgrading from the single-file prototype:** if you reuse an old database that still has the old demo password, the app refuses to start and tells you to run `--set-password`.

## Testing

```bash
python CloudShield.py --test                  # built-in checks, temporary database
python -m unittest discover -s tests -v       # HTTP, startup and command-line tests
```

What has and has not been verified is recorded in [docs/TESTING.md](docs/TESTING.md).

## Screenshots

Taken from the running application with synthetic data.

| Overview | URL analysis |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![URL analysis](docs/screenshots/url-analysis.png) |

| Zero Trust access | Threat correlations |
|---|---|
| ![Zero Trust](docs/screenshots/zero-trust.png) | ![Correlations](docs/screenshots/correlations.png) |

## Security considerations

- Passwords are hashed with PBKDF2-HMAC-SHA256 (600,000 iterations).
- MFA is TOTP (RFC 6238) with replay rejection and attempt limits. It is checked when requesting a protected resource, **not at sign-in**.
- Sessions use `HttpOnly`, `SameSite=Strict` cookies and expire after 8 hours. State-changing requests need a CSRF token.
- SQL values are passed as parameters; page output is HTML-escaped; scripts are restricted by a content security policy hash.
- The server listens on `127.0.0.1` only. **Do not expose it to a network or the internet.**
- The database holds password hashes, MFA secrets, saved API keys and submitted email text **unencrypted**. Do not share it, and use synthetic data.

Details of what was fixed: [docs/SECURITY.md](docs/SECURITY.md).

## Current limitations

- No HTTPS, so cookies are not marked `Secure`.
- Device posture is set by an administrator. There is no device attestation: a user can select any device registered to them from any machine.
- Server-side risk uses only analyzed events from the last 24 hours that an analyst tagged with `user_ref` (the user's email) or `device` (its name). The web forms do not set these fields; the API does.
- Rules are simple patterns and will produce false positives and false negatives. A low score does not mean something is safe.
- No web screen to change passwords, enrol MFA or deactivate users.
- Rate limits are kept in memory and reset on restart.
- Someone with access to the database file can rebuild the audit chain.
- One process and one SQLite file; not designed for concurrent production load.

## Future improvements

- TOTP at sign-in and in-browser enrolment.
- Encryption of stored secrets.
- Automatic linking of telemetry to users and devices.
- Audit-chain verification screen.
- HTTPS deployment guide, after a proper security review.
- Splitting the single file into modules.

## License

[MIT](LICENSE)
