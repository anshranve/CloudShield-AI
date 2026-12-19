# CloudShield AI — Project Documentation

> **Scope of this document.** Every technical statement below was checked against the source in this repository (`CloudShield.py`, `tests/test_app.py`, `.github/workflows/tests.yml`, configuration files). Where behaviour was also exercised by running the application, that is said explicitly. Where something is **not implemented**, it says so. No passwords, keys or MFA secrets appear in this file.
>
> Documented version: commit `a40df3a` (3 commits, `main`).

## Contents

1. [Project Overview](#1-project-overview)
2. [Project Features](#2-project-features)
3. [Technology Stack](#3-technology-stack)
4. [System Architecture](#4-system-architecture)
5. [AI and Detection Engine](#5-ai-and-detection-engine)
6. [Security Implementation](#6-security-implementation)
7. [Database Design](#7-database-design)
8. [Installation and Setup](#8-project-installation-and-setup)
9. [Application Workflow](#9-application-workflow)
10. [Deployment Architecture (Option A)](#10-deployment-architecture-option-a-central-server)
11. [API Documentation](#11-api-documentation)
12. [Directory Structure](#12-project-directory-structure)
13. [Testing and Validation](#13-testing-and-validation)
14. [Limitations and Future Scope](#14-limitations-and-future-scope)
15. [Conclusion](#15-conclusion)

---

## 1. Project Overview

### 1.1 Introduction

CloudShield AI is a lightweight, explainable cybersecurity platform. It is a **single Python file** (`CloudShield.py`, about 660 lines) that contains a web server, a SQLite database layer, a rule-based detection engine and a complete web interface. It combines four ideas in one small application:

- **Multi-signal threat detection** — URLs, emails and network records are analysed by separate analysers.
- **Rule-based risk scoring** — each finding comes from a named rule with visible points.
- **Incident management** — analysts group evidence into incidents and track them to resolution.
- **Zero Trust access control** — a protected resource is released only after a server-side check of role, device, MFA and risk.

It is an **educational prototype for local demonstration**. It is not a production security product, and it does not block anything on a real network.

### 1.2 Problem statement

Phishing links, deceptive email and unusual network connections are normally examined in separate tools. Many scoring tools return a number with no reasons, which makes them hard to trust, tune or learn from. Access decisions are often made on identity alone, without considering device condition or recent suspicious activity.

### 1.3 Objectives

1. Score URLs, emails and network records with rules whose reasons are shown to the user.
2. Correlate events that share an indicator (domain, IP, user, device).
3. Support a basic incident workflow with evidence, assignment, notes and a timeline.
4. Demonstrate Zero Trust: no access without passing every check on the server.
5. Keep a tamper-evident record of security-relevant actions.
6. Stay small enough that a student can read all of the code.

### 1.4 Why it is needed

It is a teaching and portfolio project that makes the whole chain visible, from signal to score, to incident, to access decision, in one place and in one readable file. It is **not** presented as a replacement for an enterprise SIEM, email gateway or identity provider.

### 1.5 Target users

| User | Use |
|---|---|
| Students and learners | Study explainable detection and Zero Trust concepts |
| Instructors | Run a self-contained demonstration |
| The project owner / developers | Portfolio piece and base for experiments |
| Roles inside the app | `requester`, `analyst`, `admin` (see 6.3) |

---

## 2. Project Features

Status key: **Implemented** = present in the code and exercised by the tests or by running the app. **Planned** = not in the code.

### 2.1 Implemented features

| # | Feature | How it works |
|---|---|---|
| 1 | **URL analyser** | `url_features()` parses the URL locally (never fetches it) and extracts: scheme, host, IP-address host, punycode (`xn--`), known shortener host, count of suspicious words, subdomain count, suspicious characters. Rules turn these into a score. |
| 2 | **Email analyser** | `email_features()` checks sender, Reply-To, Return-Path, subject, body and attachment names. Detects Reply-To / Return-Path domain mismatch, credential-request wording, urgent-payment wording, suspicious links in the body, and risky attachment extensions. Attachments are names only; no files are opened. |
| 3 | **Network record analyser** | `network_features()` validates a flow record (IPs, port, protocol, bytes, connections, duration) and flags sensitive ports, high volume, repeated connections, high frequency, and public-to-private direction. Accepts one record, a JSON batch, or a CSV/JSON file upload (max 500 records). |
| 4 | **Rule engine** | `apply_rules()` reads enabled rows from the `rules` table, matches each against the extracted features, adds points (capped at 100) and returns one finding per matched rule. |
| 5 | **Rule administration** | Administrators can add rules (restricted to known feature fields) and enable or disable any rule. Rules cannot be edited or deleted. |
| 6 | **Telemetry store** | Every analysis writes a `telemetry` row and an `analyses` row (full input JSON, up to 40,000 characters, plus findings). Four synthetic demo events are seeded and marked `synthetic`. |
| 7 | **Threat correlation** | `correlations()` groups the last 7 days of events by domain, IP, user or device and reports groups with at least two different event kinds inside any 24-hour window. |
| 8 | **Incident management** | Create incidents with evidence; add notes; change status (`Open`, `Investigating`, `Resolved`) and severity; assign to an active analyst or admin; mark false positive; link more evidence. Every action is written to a per-incident timeline. |
| 9 | **Zero Trust access decisions** | `decision()` returns `ALLOW`, `VERIFY` or `DENY` from policy, role, device posture, MFA and risk. Protected content is returned only on `ALLOW`. Every decision is stored. |
| 10 | **TOTP MFA** | RFC 6238 codes (HMAC-SHA1, 6 digits, 30 s). One step of clock drift accepted; a used step is rejected; 5 wrong codes lock MFA attempts for 5 minutes per user. |
| 11 | **Server-observed risk** | `observed_risk()` takes the highest score of real (non-synthetic) telemetry in the last 24 hours that is tagged with the user's email or the selected device's name. The effective risk is the higher of this and the client's value. |
| 12 | **User, device and policy administration** | Admins add users, register devices, set device posture (`trusted` / `untrusted` / `blocked`), and edit per-resource policies. |
| 13 | **Hash-chained audit log** | Each audit row stores the previous row's hash; SQLite triggers reject `UPDATE` and `DELETE` on the table. |
| 14 | **Optional reputation lookups** | VirusTotal (domain) and AbuseIPDB (IP) lookups when an API key is configured. Disabled by default. |
| 15 | **Web interface** | A responsive single-page UI embedded in the Python file with 15 pages (see 2.3). |
| 16 | **Command-line tools** | `--test`, `--set-password EMAIL`, `--setup-mfa EMAIL`, `--no-browser`. |
| 17 | **First-run admin setup** | Admin password from environment or terminal prompt; never printed; never reset on restart. |

### 2.2 Not implemented (planned / absent)

These are **not** in the code:

- TOTP at sign-in (MFA is checked only on the Zero Trust access request).
- In-browser MFA enrolment, password change or user deactivation (done by CLI only, or not at all).
- Encryption of stored secrets (MFA secrets and saved API keys are plaintext in SQLite).
- Automatic linking of telemetry to users and devices.
- Any machine-learning model (see section 5).
- HTTPS, non-localhost binding, multi-server or multi-process deployment (see section 10).
- Email/SMS alerts, automatic blocking or any automated response.
- Real device-posture collection (posture is a value an admin sets).
- A screen to verify the audit hash chain (the chain is verified only by a self-test).

### 2.3 Web pages

Overview, Telemetry, URL Analysis, Email Analysis, Network Analysis, Threat Correlations, Incidents, Users, Devices, Protected Resources, Zero Trust Access, Security Policies, Integrations, Audit Logs, Settings. Headless-browser testing confirmed that all 15 load without an error message for an admin.

---

## 3. Technology Stack

### 3.1 Summary

| Layer | Technology | Where defined |
|---|---|---|
| Language | Python 3.10+ (CI tests 3.10 and 3.13) | `CloudShield.py` line 16 check |
| Web framework | FastAPI | `requirements.txt`: `fastapi>=0.115,<1` |
| Server | Uvicorn | `uvicorn>=0.30,<1` |
| Configuration | python-dotenv | `python-dotenv>=1.0,<2` |
| Database | SQLite via the standard-library `sqlite3` | `init_db()` |
| Frontend | Plain HTML, CSS and JavaScript in a Python string `HTML` | no build step, no framework, no external CDN |
| Tests | Standard-library `unittest` plus built-in `--test` | `tests/test_app.py` |
| CI | GitHub Actions | `.github/workflows/tests.yml` |

### 3.2 Security-related libraries

There is **no third-party security library**. Everything is from the Python standard library:

| Need | Module |
|---|---|
| Password hashing | `hashlib.pbkdf2_hmac` (SHA-256) |
| Constant-time compare | `hmac.compare_digest` |
| TOTP | `hmac`, `hashlib.sha1`, `struct`, `base64` |
| Random tokens | `secrets` |
| Audit hashes | `hashlib.sha256` |
| SQL safety | `sqlite3` parameter binding |
| IP parsing | `ipaddress` |

### 3.3 APIs and integrations

| Integration | Endpoint called | Condition |
|---|---|---|
| VirusTotal | `https://www.virustotal.com/api/v3/domains/<domain>` | API key set; analyst or admin triggers a lookup |
| AbuseIPDB | `https://api.abuseipdb.com/api/v2/check?ipAddress=…&maxAgeInDays=90` | same |

Keys come from `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` first, otherwise from the `settings` table. The timeout is 5 seconds and the response read is capped at 100,000 bytes. A failure returns a message and local analysis is unaffected. **These live lookups were not tested** (no keys or internet access in the test environment). A lookup sends the domain or IP to the provider.

### 3.4 AI / ML components

**None.** There is no trained model, no LLM, no neural network and no statistical learning. "AI" in the name refers to the goal of explainable automated analysis, which is achieved with rules. See section 5.

---

## 4. System Architecture

### 4.1 Overall architecture

```mermaid
flowchart TB
    subgraph Browser["Browser (localhost)"]
        UI["Embedded single-page UI<br/>HTML + CSS + JavaScript"]
    end
    subgraph Process["One Python process: CloudShield.py"]
        MW["Middleware protect()<br/>host check, size, origin, security headers"]
        AUTH["auth(): session cookie, role, CSRF"]
        API["FastAPI route handlers"]
        DET["Detection: url / email / network features<br/>apply_rules()"]
        COR["correlations()"]
        INC["Incident logic"]
        ZT["Zero Trust: observed_risk(), verify_otp(), decision()"]
        AUD["audit(): hash chain"]
    end
    DB[("SQLite file<br/>CloudShield.sqlite3")]
    EXT["VirusTotal / AbuseIPDB<br/>(optional)"]
    UI -- "JSON over HTTP" --> MW --> AUTH --> API
    API --> DET & COR & INC & ZT
    DET & INC & ZT --> AUD
    API <--> DB
    AUD --> DB
    API -. "only if key configured" .-> EXT
```

Code order inside `CloudShield.py`: configuration and helpers → database and `init_db()` → detection and correlation → middleware, `auth()`, `decision()` and routes → the `HTML` string → self-tests and command-line entry point.

### 4.2 Frontend–backend communication

- The page is served at `GET /`. The browser then calls `/api/...` with `fetch`, sending and receiving JSON.
- The session is an `HttpOnly` cookie named `cs_session`. The JavaScript never sees it.
- For state-changing requests the JavaScript adds `X-CSRF-Token`, a value it obtains from `GET /api/me`.
- All dynamic text is inserted through an `esc()` HTML-escaping function before it is placed in the page.
- Errors come back as `{"error": "message"}` with a suitable HTTP status; the UI shows them in a toast.

### 4.3 Database architecture

One SQLite file with 14 tables and 2 triggers (section 7). Each request opens its own connection through the `conn()` context manager (one transaction per block: commit on success, roll back on exception, always close). Write handlers also take a process-wide `threading.RLock` (`LOCK`).

### 4.4 Authentication and authorization flow

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant D as SQLite
    B->>S: POST /api/login {email, password}
    S->>S: Check per-IP failure count (max 10 / 5 min)
    S->>D: Load user by email
    S->>S: PBKDF2 verify (dummy hash if user unknown)
    alt valid
        S->>D: Delete old/expired sessions, insert SHA-256(token) + csrf
        S->>D: Audit login_success
        S-->>B: Set-Cookie cs_session (HttpOnly, SameSite=Strict, 8 h)
        B->>S: GET /api/me
        S-->>B: user info + csrf token
    else invalid
        S->>D: Audit login_failed (committed)
        S-->>B: 401 (or 429 after 10 failures)
    end
    B->>S: POST /api/... with cookie + X-CSRF-Token
    S->>D: Look up session by token hash, check expiry and active user
    S->>S: Check role >= required role, check CSRF token
    S-->>B: Result
```

Authorization is a three-level role order: `requester (0) < analyst (1) < admin (2)`. Each route states its minimum role through `auth(c, request, role, mutate)`; `mutate=True` additionally enforces the CSRF header.

### 4.5 Security analysis workflow

```mermaid
flowchart LR
    A["Analyst submits URL / email / network record"] --> B["Validate input<br/>(types, lengths, ranges)"]
    B --> C["Extract features<br/>(regex, parsing, thresholds)"]
    C --> D["apply_rules():<br/>match enabled rules, add points, cap 100"]
    D --> E["Severity: Low / Medium / High / Critical"]
    E --> F[("telemetry + analyses rows")]
    F --> G["audit entry"]
    F --> H["correlations():<br/>shared domain / IP / user / device in 24 h"]
    F --> I["Analyst opens incident<br/>and attaches evidence"]
    F --> J["observed_risk():<br/>raises later access decisions"]
```

### 4.6 Zero Trust decision flow

```mermaid
flowchart TD
    R["POST /api/access"] --> V["Validate request; auth + CSRF"]
    V --> OR["risk = max(client risk, observed_risk)"]
    OR --> OT["verify_otp(): TOTP check, replay and lockout"]
    OT --> P{"Enabled policy?"}
    P -- no --> DENY1["DENY"]
    P -- yes --> RK{"risk > max_risk?"}
    RK -- yes --> DENY2["DENY"]
    RK -- no --> RL{"role >= min_role?"}
    RL -- no --> DENY3["DENY"]
    RL -- yes --> DV{"Device given but not<br/>owned by user?"}
    DV -- yes --> DENY4["DENY"]
    DV -- no --> BL{"Device blocked?"}
    BL -- yes --> DENY5["DENY"]
    BL -- no --> TD{"Trusted device required"}
    TD -- "required, none given" --> DENY6["DENY"]
    TD -- "required, not trusted" --> VER1["VERIFY"]
    TD -- "ok / not required" --> MF{"MFA required and<br/>no valid code?"}
    MF -- yes --> VER2["VERIFY"]
    MF -- no --> ALLOW["ALLOW + content returned"]
```

Note that a supplied TOTP code is checked, and its time step consumed, **before** the policy is evaluated, so a valid code is used up even if the final result is `DENY`.

---

## 5. AI and Detection Engine

### 5.1 What it is

A **rule-based** engine. All "intelligence" is hand-written feature extraction plus a table of rules. There is no machine learning.

### 5.2 Step 1 — feature extraction (code)

Features are computed by ordinary Python: URL parsing, regular expressions, set membership and numeric thresholds.

**URL features** (`url_features`)

| Feature | How computed |
|---|---|
| `scheme` | `http` or `https` (other schemes rejected with 400) |
| `is_ip` | host parses with `ipaddress.ip_address` |
| `punycode` | `'xn--'` appears in host |
| `shortener` | host is **exactly** one of `bit.ly, tinyurl.com, t.co, goo.gl, ow.ly, is.gd, buff.ly, cutt.ly, rebrand.ly` |
| `suspicious_words` | number of distinct words from `login, verify, password, secure, urgent, account, update, wallet, payment` found (as substrings) in the lower-cased, URL-decoded URL |
| `subdomains` | number of host labels minus 2 (not below 0) |
| `suspicious_chars` | 1 if `@` in the authority, a backslash, `%00`, three or more `%`, or four or more `-` |
| `user_info` | URL contains a username or password (computed, but no default rule uses it) |

**Email features** (`email_features`)

| Feature | How computed |
|---|---|
| `reply_mismatch` | Reply-To domain differs from sender domain |
| `header_mismatch` | Return-Path domain differs from sender domain |
| `credential_request` | whole-word regex `passwords?`, `otp`, `verification codes?`, `sign.?in`, `login`, `credentials?` in subject + body |
| `urgent_payment` | an urgency word (`urgent(ly)`, `immediately`, `within 24 hours`, `today`) **and** a payment word (`payment(s)`, `invoice(s)`, `wire`, `bank(ing)`, `transfer(s)`, `gift card`) |
| `bad_links` | count of up to 30 body links that are plain `http`, IP-based, punycode, a known shortener, contain a suspicious word, or fail to parse |
| `risky_attachment` | any attachment name ends in `.exe .scr .js .vbs .bat .cmd .ps1 .zip .iso .html` |

**Network features** (`network_features`)

| Feature | Condition |
|---|---|
| `bad_port` | destination port in 21, 23, 3389, 445, 4444, 6667 |
| `high_bytes` | bytes > 100,000,000 |
| `repeated` | connections ≥ 30 |
| `high_frequency` | connections ÷ duration_seconds ≥ 2 |
| `public_to_private` | source not private and destination private (Python's `ipaddress` definition) |

Defaults when omitted: bytes 0, connections 1, duration 60 s. Protocol must be TCP, UDP or ICMP.

### 5.3 Step 2 — rules and scoring

Rules live in the `rules` table: `kind, field, operator, value, points, explanation, enabled`. For each enabled rule of the right kind, `apply_rules()` looks up `features[field]` and compares using one of:

- `eq` — case-insensitive string equality (booleans become `"true"`/`"false"`)
- `gte` — numeric greater-or-equal
- `contains` — case-insensitive substring

Matches add `points`. The final score is `min(100, sum)`.

| Score | Severity |
|---|---|
| 0–29 | Low |
| 30–59 | Medium |
| 60–79 | High |
| 80–100 | Critical |

**Default rules (18):**

| Kind | Field | Match | Points | Explanation |
|---|---|---|---|---|
| url | is_ip | eq true | 25 | URL uses an IP address |
| url | scheme | eq http | 20 | Connection is unencrypted |
| url | punycode | eq true | 25 | Punycode may disguise a domain |
| url | shortener | eq true | 20 | URL shortener obscures destination |
| url | suspicious_words | gte 1 | 20 | URL contains credential or urgency terms |
| url | subdomains | gte 3 | 15 | Unusually deep subdomain |
| url | suspicious_chars | gte 1 | 15 | Suspicious characters or encoding |
| email | reply_mismatch | eq true | 25 | Reply-To domain differs from sender |
| email | credential_request | eq true | 30 | Message requests credentials |
| email | urgent_payment | eq true | 35 | Urgent payment language |
| email | bad_links | gte 1 | 25 | Embedded suspicious link |
| email | header_mismatch | eq true | 20 | From and Return-Path mismatch |
| email | risky_attachment | eq true | 25 | Risky attachment metadata |
| network | bad_port | eq true | 20 | Sensitive or commonly abused port |
| network | high_bytes | eq true | 25 | Unusual traffic volume |
| network | repeated | eq true | 25 | Repeated connections |
| network | high_frequency | eq true | 25 | High connection frequency |
| network | public_to_private | eq true | 15 | Public source to private destination |

### 5.4 Why the output is explainable

Each result contains a `findings` list. Every finding names the **rule id**, a plain-language **explanation**, the **points** added, and the **evidence** value that triggered it. The complete `features` dictionary is returned as well. Example (real output from the running app for `http://192.0.2.1/login`, user-tagged):

```json
{
  "score": 65, "severity": "High",
  "findings": [
    {"rule_id": 1, "explanation": "URL uses an IP address", "points": 25, "evidence": "True"},
    {"rule_id": 2, "explanation": "Connection is unencrypted", "points": 20, "evidence": "http"},
    {"rule_id": 5, "explanation": "URL contains credential or urgency terms", "points": 20, "evidence": "1"}
  ]
}
```

When no rule matches, the single finding says that no configured rule matched and that missing data does not establish safety. A score of 0 is therefore **not** a statement that something is safe.

### 5.5 Correlation (a second rule layer)

`correlations()` loads up to 500 events from the last 7 days and, for each indicator type (`domain`, `ip`, `user_ref`, `device`), groups events with the same value. Within each group it slides a 24-hour window and keeps windows that contain at least two **different** event kinds (url / email / network). It reports the best window per group (highest maximum score, then size) and returns up to 100 groups, highest score first. Verified on the demo data: IP `198.51.100.8`, domain `login-verify.example`, device `Unpatched test device` and user `requester@cloudshield.local` all correlate.

### 5.6 Machine learning

None is implemented. The correlation and risk functions are deterministic arithmetic and grouping. Nothing is trained, nothing adapts, and results do not change unless a rule, policy or input changes.

### 5.7 Known weaknesses of the engine

- Rules are simple patterns; both false positives and false negatives are expected.
- Shortener detection compares the exact host, so `www.bit.ly` is **not** flagged (verified).
- Python treats RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) as *private*, so a "public" source in those ranges does not trigger `public_to_private` (verified).
- `subdomains` counts labels minus two, so `example.co.uk` counts as one subdomain and an IPv4 address counts as two.
- Word matching in URLs is by substring.
- The email form in the UI sends attachment names with size 0 and no body parsing of attachments.

---

## 6. Security Implementation

Only mechanisms that exist in the code are listed.

### 6.1 Passwords

- Algorithm: PBKDF2-HMAC-SHA256, **600,000 iterations**, 16-byte random salt, stored as `pbkdf2_sha256$<iterations>$<salt_b64>$<hash_b64>`.
- Verification uses `hmac.compare_digest`. Hashes in the older prototype format (310,000 iterations) still verify.
- Password rule: 12–1024 characters and at least 5 distinct characters. There is no breached-password or complexity check.
- Login always runs a hash comparison, using a dummy hash for unknown users, to reduce timing differences.
- On startup, if an existing active admin account still uses the old demo password, the app refuses to start and tells the owner to run `--set-password`.

### 6.2 Authentication and sessions

- Login: `POST /api/login`. Failed attempts are counted **per client IP address, in memory**: 10 failures in 5 minutes returns HTTP 429. Successes reset the count.
- Both successful and failed logins are written to the audit log (failures are committed before the error is returned).
- Session token: `secrets.token_urlsafe(32)`; only its SHA-256 hash is stored. Lifetime 8 hours. A new login removes the presented old session and any expired ones. Logout deletes the session.
- Cookie: `HttpOnly`, `SameSite=Strict`, `Max-Age=28800`. It is **not** marked `Secure` (the app is HTTP-only).
- The CLI `--set-password` also deletes that user's sessions. The web API has no password-change endpoint.

### 6.3 Authorization

| Role | Level | Can do |
|---|---|---|
| requester | 0 | See own telemetry, own devices, own decisions, resources list, summary; request access |
| analyst | 1 | Plus all telemetry, analyses, run analysers, correlations, incidents, reputation lookups |
| admin | 2 | Plus users, devices (create / posture), policies, rules, integration keys, audit log |

Requesters only receive their own telemetry (matched on `user_ref` = their email).

### 6.4 MFA / TOTP

- Standard RFC 6238 TOTP: 160-bit random base32 secret, HMAC-SHA1, 6 digits, 30-second step. Implementation checked against the RFC 6238 test vectors (self-test).
- Enrolment: `python CloudShield.py --setup-mfa EMAIL` prints the secret and an `otpauth://` URI **once** to the terminal. Running it again replaces the secret.
- Verification accepts the previous, current and next time step; a step is accepted only if it is newer than the last accepted step (`otp_counter`), so a code cannot be reused.
- 5 wrong codes per user in 5 minutes returns HTTP 429 (in memory).
- **Where it applies:** MFA is evaluated only when requesting a protected resource, not at sign-in.
- The TOTP secret is stored **in plaintext** in the `users` table.
- An admin can also pre-set `CLOUDSHIELD_ADMIN_TOTP_SECRET` for the first admin at database creation.

### 6.5 SQL injection

Every query that includes data uses `?` placeholders. The only string-built queries are fixed constants (for example the table in `list_data`, selected from a hard-coded dictionary). A test stores `x'); DROP TABLE users;--` as an incident title and confirms it is kept as text and the `users` table still works.

### 6.6 XSS

- Server responses are JSON; the page is a static string.
- All dynamic values placed into HTML go through `esc()`, which escapes `& < > " '`.
- Content-Security-Policy: `default-src 'none'; script-src 'sha256-<hash of the page script>'; style-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'`. Scripts must match the hash; **inline styles are still allowed**.
- Other headers: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.

### 6.7 CSRF and request origin

- Every mutating endpoint except login requires a per-session `X-CSRF-Token` (constant-time compare).
- For POST/PUT/PATCH/DELETE, if an `Origin` header is present its host must equal the `Host` header.
- The cookie is `SameSite=Strict`.
- Login itself has no CSRF token (there is no session yet); it relies on SameSite and the Origin check.

### 6.8 Other request protections

- **Host allow-list:** only `127.0.0.1` and `localhost` are accepted; anything else returns 403.
- **Body limit:** 2 MB, enforced both from `Content-Length` and while streaming. Anonymous callers are rejected (401) before the body is read.
- **Content type:** JSON only.
- **Input validation:** explicit type, length and range checks on every endpoint. Malformed input returns 4xx rather than crashing (tests cover this).
- **Network binding:** the server binds `127.0.0.1` only (hard-coded `HOST`).
- **Database file:** `chmod 600` is attempted after initialisation.
- **No outbound fetch of submitted URLs.** Only the two optional reputation calls use the network.

### 6.9 Secrets and environment variables

| Variable | Use |
|---|---|
| `CLOUDSHIELD_ADMIN_EMAIL` | First admin email (default `admin@cloudshield.local`) |
| `CLOUDSHIELD_ADMIN_PASSWORD` | First admin password; if empty the terminal prompts |
| `CLOUDSHIELD_ADMIN_TOTP_SECRET` | Optional pre-set base32 secret |
| `CLOUDSHIELD_DB` | Database path relative to the project folder |
| `CLOUDSHIELD_PORT` | Port; empty or `0` picks a free port |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY` | Enable lookups |

Variables load from the real environment first, then from `.env` in the project folder. `.env` and database files are in `.gitignore`; `.env.example` contains no values. The admin password is read **only when the database is first created** and is never printed. Keys saved through the web page are stored unencrypted in the `settings` table.

### 6.10 Audit log

Each row stores `prev_hash` and `chain_hash = SHA-256(prev|time|actor|action|details)`. Triggers `audit_no_update` and `audit_no_delete` abort modifications. This detects ordinary edits only; anyone able to write to the database file can drop the triggers and rebuild the chain. The hash chain is verified in a self-test, not by a runtime feature.

---

## 7. Database Design

### 7.1 Type and location

SQLite 3 through Python's `sqlite3`. Default file `CloudShield.sqlite3` in the project folder (overridable by `CLOUDSHIELD_DB`). Foreign keys are switched on per connection. Created automatically on first start by `init_db()`, which uses `CREATE TABLE IF NOT EXISTS` and adds the `users.otp_counter` column to older databases.

### 7.2 Tables

| Table | Purpose |
|---|---|
| `users` | Accounts: email (unique), name, role, password hash, TOTP secret, `otp_counter`, active flag |
| `sessions` | Server-side sessions: SHA-256 of token, user, CSRF token, expiry |
| `devices` | Registered devices: name, owner, posture (`trusted`/`untrusted`/`blocked`) |
| `resources` | Protected demo resources and their content |
| `policies` | One per resource: minimum role, trusted-device flag, MFA flag, maximum risk, enabled |
| `rules` | Detection rules (kind, field, operator, value, points, explanation, enabled) |
| `telemetry` | One row per analysed or seeded event: kind, source, domain, IP, user ref, device, score, severity, summary, synthetic flag |
| `analyses` | Full input JSON and findings JSON for each analysis, linked to its telemetry row |
| `incidents` | Case record: title, severity, status, assignee, description, false-positive flag |
| `incident_evidence` | Many-to-many link between incidents and telemetry |
| `incident_timeline` | Per-incident history of actions |
| `decisions` | Every Zero Trust decision with its reason and risk |
| `audit` | Hash-chained, append-only security log |
| `settings` | Key-value store, used for saved integration keys |

### 7.3 Schema diagram

Solid relationships are declared as `FOREIGN KEY` constraints. Relationships marked "logical" are used by queries but **not** enforced by the database.

```mermaid
erDiagram
    users ||--o{ sessions : "FK user_id"
    users ||--o{ devices : "FK owner_id"
    users |o--o{ incidents : "FK assignee_id"
    resources ||--|| policies : "FK resource_id"
    telemetry ||--o| analyses : "FK telemetry_id"
    incidents ||--o{ incident_evidence : "logical"
    telemetry ||--o{ incident_evidence : "logical"
    incidents ||--o{ incident_timeline : "logical"
    users ||--o{ decisions : "logical user_id"
    resources ||--o{ decisions : "logical resource_id"
    devices ||--o{ decisions : "logical device_id"
    users {
        int id PK
        text email UK
        text name
        text role
        text password_hash
        text otp_secret
        int otp_counter
        int active
    }
    sessions {
        text hash PK
        int user_id FK
        text csrf
        int expires
    }
    devices {
        int id PK
        text name
        int owner_id FK
        text posture
        int registered_at
    }
    resources {
        int id PK
        text name UK
        text description
        text min_role
        text content
    }
    policies {
        int id PK
        int resource_id FK
        text min_role
        int trusted_device
        int mfa
        int max_risk
        int enabled
    }
    rules {
        int id PK
        text kind
        text field
        text operator
        text value
        int points
        text explanation
        int enabled
    }
    telemetry {
        int id PK
        int at
        text kind
        text source
        text domain
        text ip
        text user_ref
        text device
        int score
        text severity
        text summary
        int synthetic
    }
    analyses {
        int id PK
        int at
        text kind
        text input_json
        int score
        text severity
        text findings_json
        int telemetry_id FK
    }
    incidents {
        int id PK
        int created_at
        int updated_at
        text title
        text severity
        text status
        int assignee_id FK
        text description
        int false_positive
    }
    incident_evidence {
        int incident_id PK
        int telemetry_id PK
    }
    incident_timeline {
        int id PK
        int incident_id
        int at
        text actor
        text action
        text note
    }
    decisions {
        int id PK
        int at
        int user_id
        int device_id
        int resource_id
        text decision
        text reason
        int risk
    }
    audit {
        int id PK
        int at
        text actor
        text action
        text details
        text prev_hash
        text chain_hash
    }
    settings {
        text key PK
        text value
    }
```

Note: `telemetry.user_ref` and `telemetry.device` are free text (an email and a device *name*), not foreign keys. That is why risk linkage depends on analysts tagging events (section 14).

### 7.4 Seed data (created only on an empty database)

- Users: one admin (from your configuration), plus `analyst@cloudshield.local` and `requester@cloudshield.local` with random, unknown passwords (use `--set-password` to use them).
- Resources and policies: Demo Dashboard (requester), Demo Evidence (analyst), Demo Vault (admin). Every policy: MFA required, max risk 69; trusted device required except for the Dashboard.
- Devices: `Admin laptop` (trusted) and `Unpatched test device` (untrusted), both owned by the admin.
- 18 default rules; 4 synthetic telemetry events (marked `synthetic`); one synthetic open incident linking three of them.

### 7.5 Data flow

```mermaid
flowchart LR
    IN["Analyzer input"] --> T["telemetry"]
    IN --> A["analyses (input + findings)"]
    T --> C["correlations() (read-only query)"]
    T --> E["incident_evidence"] --> I["incidents"] --> TL["incident_timeline"]
    T --> OR["observed_risk()"] --> D["decisions"]
    all["every state-changing action"] --> AU["audit"]
```

---

## 8. Project Installation and Setup

### 8.1 Prerequisites

- Python **3.10 or newer** (`python --version`).
- `git`.
- An authenticator app (Google Authenticator, Microsoft Authenticator, Aegis, etc.) to try the Demo Vault.
- Internet only for installing packages; the app itself needs none.

### 8.2 Clone

```bash
git clone https://github.com/<your-account>/CloudShield-AI.git
cd CloudShield-AI
```

The repository is private; you must be signed in to GitHub with access.

### 8.3 Virtual environment

```bash
python -m venv .venv
source .venv/bin/activate            # Windows PowerShell: .venv\Scripts\Activate.ps1
```

### 8.4 Dependencies

```bash
python -m pip install -r requirements.txt
```

This installs FastAPI, Uvicorn and python-dotenv (plus their dependencies). The application never installs packages itself; if one is missing it prints the command above and exits.

### 8.5 Environment configuration (optional)

```bash
cp .env.example .env          # Windows: copy .env.example .env
```

Edit `.env` only if you want to pre-set the admin email or password, a fixed port, or API keys. **Never commit `.env`.** If you leave `CLOUDSHIELD_ADMIN_PASSWORD` empty, you are prompted in the terminal at first run (recommended; the typing is hidden).

### 8.6 Database initialisation

Automatic. On the first `python CloudShield.py` the file `CloudShield.sqlite3` is created next to the script, with the schema and seed data from section 7.4.

### 8.7 Run

```bash
python CloudShield.py              # opens your browser
python CloudShield.py --no-browser # prints the URL only
```

The console shows `CloudShield AI: http://127.0.0.1:<port>/` and the database path. The port is random unless `CLOUDSHIELD_PORT` is set. If the admin has no MFA yet, a reminder with the exact command is printed.

### 8.8 First-time admin setup and MFA enrolment

1. First run: enter the admin password when prompted (12+ characters). It is hashed and stored; it is not shown again and a restart will not change it.
2. Sign in in the browser with `admin@cloudshield.local` (or the email you configured) and that password.
3. Enrol MFA in a terminal (the app may be running at the same time):
   ```bash
   python CloudShield.py --setup-mfa admin@cloudshield.local
   ```
   Add the printed secret to your authenticator app (manual entry, "time based"). Treat the secret as a password; do not paste it into chat, issues or screenshots.
4. Open **Zero Trust Access**, choose **Demo Vault** and **Admin laptop**, enter the current 6-digit code. The result should be `ALLOW` and the Vault text is shown.
5. Each code works once. Without a code you get `VERIFY`.

Other commands:

```bash
python CloudShield.py --set-password EMAIL   # reset any user's password (also logs them out)
python CloudShield.py --test                 # built-in checks on a temporary database
python -m unittest discover -s tests -v      # full test suite
```

### 8.9 Common problems

| Symptom | Cause / fix |
|---|---|
| `Missing dependency "fastapi"` | Run `python -m pip install -r requirements.txt` inside the virtual environment |
| `First run: set CLOUDSHIELD_ADMIN_PASSWORD` | No terminal available for the prompt; set the variable in `.env` or the environment |
| `still uses the old demo password` | Database came from the old prototype; run `--set-password EMAIL` |
| `Invalid host` (403) | You opened the app by a name other than `127.0.0.1` / `localhost` |
| Always `VERIFY` | MFA not enrolled, code expired, or code already used; wait for the next code |

---

## 9. Application Workflow

```mermaid
flowchart TD
    S["Start: python CloudShield.py"] --> DBI["init_db(): schema, seed data, first admin"]
    DBI --> L["User opens page and signs in"]
    L --> OV["Overview: counts, severity bars, recent events"]
    OV --> AN{"Analyst / admin chooses"}
    AN --> U["URL / Email / Network analysis"]
    U --> SC["Features, rules, score, severity, explanations"]
    SC --> ST["Saved as telemetry + analysis + audit entry"]
    ST --> CO["Threat Correlations page groups related events"]
    ST --> IC["Create incident, attach telemetry as evidence"]
    CO --> IC
    IC --> WK["Assign, note, severity, status, false positive"]
    WK --> RS["Resolved"]
    L --> ZT["Any user: Zero Trust Access page"]
    ST -. "tagged events raise risk" .-> ZT
    ZT --> DEC["ALLOW (content shown) / VERIFY / DENY, stored in decisions + audit"]
    L --> AD["Admin: users, devices, policies, rules, integrations, audit"]
```

Walk-through:

1. **Login.** The user signs in; the browser calls `/api/me`, learns role and CSRF token, and builds the navigation.
2. **Overview.** `GET /api/summary` returns counts and the eight most recent visible events.
3. **Analysis.** An analyst submits a URL, an email or a network record (or uploads CSV/JSON). The server validates, extracts features, applies the enabled rules and returns score, severity, findings and features. The result is saved as telemetry and an analysis row, and an audit entry is added.
4. **Correlation.** The Threat Correlations page runs `correlations()` over recent telemetry.
5. **Incident handling.** The analyst creates an incident with evidence IDs, assigns it, adds notes, changes severity and status, links more evidence, and marks false positives. Each step is written to the timeline and audit log.
6. **Access request.** Any user picks a resource, a registered device, a TOTP code and (optionally) extra risk. The server verifies the code, computes effective risk, evaluates the policy, records the decision and returns content only on `ALLOW`.
7. **Administration.** Admins manage users, device posture, policies, rules and integration keys, and read the audit log.

Two details that matter for the demonstration:

- The web analysis forms do **not** send `user_ref` or `device`. Events from the forms therefore do not influence anyone's access risk. Only events submitted through the API with those fields (or the seeded synthetic events, which are deliberately excluded) are linked.
- Telemetry visible to a requester is only what is tagged with their email.

---

## 10. Deployment Architecture (Option A: central server)

**Selected approach:** one central server running one instance of the application, with one shared central database, used by multiple users and devices.

### 10.1 Target design

```mermaid
flowchart LR
    U1["User A browser"] & U2["User B browser"] & U3["User C browser"] --> N["Network access path<br/>(NOT YET CONFIGURED)"]
    N --> SRV["Central server<br/>one CloudShield.py process"]
    SRV --> DB[("One shared SQLite file<br/>on the server")]
```

All users would talk to the same process and read and write the same database, so incidents, telemetry, rules, devices, policies and the audit log are shared automatically.

### 10.2 What is implemented today

| Capability | Status |
|---|---|
| Multiple user accounts with roles, in one shared database | **Implemented** |
| Server-side sessions, so many users can be signed in at once | **Implemented** |
| Shared incidents, evidence, timeline, rules, policies, devices, audit | **Implemented** (all state is in the one database) |
| Safe concurrent writes inside a single process | **Implemented** (`RLock` plus SQLite busy timeout of 10 s) |
| Configurable port (`CLOUDSHIELD_PORT`) and database location (`CLOUDSHIELD_DB`) | **Implemented** |
| Admin creating accounts for other people | **Implemented** (Users page / `POST /api/users`) |

**Tested:** two users (an admin and an analyst) signed in at once and the admin saw the incident the analyst created. The test used a local relay that forwards a different port to the app (a stand-in for an SSH port-forward). This is a functional check on one machine, **not** a network deployment.

### 10.3 What still requires deployment work

The application is currently hard-wired for single-machine use. For Option A the following are **not implemented** and need code and/or configuration:

| Item | Why it is needed | Current behaviour |
|---|---|---|
| Listening beyond localhost | Other devices must reach the server | `HOST='127.0.0.1'` is a constant; there is no setting |
| Host allow-list | Requests with another host name are refused | Only `127.0.0.1` and `localhost` pass; any server name returns 403 |
| HTTPS | Passwords, cookies and TOTP codes would cross the network | None; cookie lacks `Secure` |
| Real client address for rate limiting | Behind a proxy every user appears as the proxy | Uses `request.client.host`, with no proxy-header handling |
| Process supervision | Keep it running, restart on crash, log | None |
| Backups and database location | Central data must be protected | Manual; file is created with mode 600 where the OS allows |
| Secrets at rest | MFA secrets and API keys sit in the shared DB | Plaintext |
| Web-based MFA enrolment, password change, user deactivation | Remote users cannot use the server terminal | CLI only, on the server |
| Multi-process / multi-server scaling | SQLite plus in-memory rate limits and a process-local lock | Run **one** process only |
| Security review and hardening | Not designed or reviewed for hostile networks | The code states it is a local prototype |

### 10.4 Safest way to try Option A now

Keep the app listening on localhost on the server and let each user reach it through an **SSH tunnel** (for example `ssh -L 8000:127.0.0.1:8000 user@server`, with `CLOUDSHIELD_PORT=8000`), then browse `http://localhost:8000`. This needs no application change because the browser still sends `Host: localhost:8000`. Users need SSH accounts, which keeps the network exposure to SSH only. This path was simulated, not tested over a real network.

### 10.5 If a reverse proxy is used later

A proxy such as nginx or Caddy terminating HTTPS would also require code changes: a setting for the allowed public host name, a way to trust the forwarded client address, the `Secure` cookie flag, and an updated Origin comparison. These are not present and should be treated as new, security-sensitive work with their own tests. Do not simply change `HOST` to `0.0.0.0`: with the current Host check this would not work, and removing the check without HTTPS would expose logins in clear text.

---

## 11. API Documentation

**Conventions**

- Base path `/api`. Bodies and responses are JSON (`Content-Type: application/json` required on POST).
- **Auth** column: the lowest role allowed. "—" means no session required. **CSRF** = needs header `X-CSRF-Token` (value from `GET /api/me`) in addition to the cookie.
- Errors: `{"error": "<message>"}` with status 400 (invalid input), 401 (not signed in), 403 (role, CSRF, origin or host), 404, 409 (duplicate email), 413 (too large), 429 (rate limit).
- FastAPI's own path-parameter type errors (for example a non-numeric `{iid}`) are not given a custom handler; they follow FastAPI's default format. This case is not covered by the tests.
- Interactive API docs (`/docs`, `/redoc`, `/openapi.json`) are disabled.

### 11.1 Session

| Method | Path | Auth | CSRF | Request body | Success response |
|---|---|---|---|---|---|
| GET | `/` | — | — | — | HTML page |
| POST | `/api/login` | — | no | `email`, `password` | `{"ok": true}` + cookie |
| POST | `/api/logout` | any | yes | `{}` | `{"ok": true}` |
| GET | `/api/me` | any | — | — | `{id, email, name, role, csrf}` |
| GET | `/api/summary` | any | — | — | `{users, devices, resources, telemetry, incidents (open), decisions, severity:[{severity,count}], recent:[telemetry…]}` |
| GET | `/api/help` | any | — | — | `{text}` |

### 11.2 Read endpoints (`GET /api/{name}`)

| Path | Min role | Response |
|---|---|---|
| `/api/telemetry` | requester (own events only; analyst+ all) | Array of telemetry rows, newest first, max 300 |
| `/api/analyses` | analyst | Array, max 100: `id, at, kind, input_json, score, severity, findings_json, telemetry_id` |
| `/api/incidents` | analyst | Array of incidents plus `assignee` email |
| `/api/incidents/{iid}` | analyst | `{incident, evidence:[telemetry], timeline:[…]}` |
| `/api/correlations` | analyst | Array of `{field, value, event_ids, kinds, max_score, start, end}` |
| `/api/users` | admin | `[{id, email, name, role, active}]` (no hashes or secrets) |
| `/api/devices` | requester (own only; admin all) | `[{id, name, owner_id, posture, registered_at, owner}]` |
| `/api/resources` | requester | `[{id, name, description, min_role}]` (no content) |
| `/api/policies` | admin | `[{id, resource_id, min_role, trusted_device, mfa, max_risk, enabled, resource}]` |
| `/api/rules` | admin | Array of rule rows |
| `/api/decisions` | requester (own only) | Array, max 200, with `user_email` and `resource` |
| `/api/audit` | admin | Last 200: `id, at, actor, action, details, prev_hash, chain_hash` |
| `/api/integrations` | admin | `{"virustotal": bool, "abuseipdb": bool}` (never the keys) |

Any other name returns 404.

### 11.3 Analysis

| Method | Path | Min role | CSRF | Body | Response |
|---|---|---|---|---|---|
| POST | `/api/analyze/url` | analyst | yes | `url` (≤2048 chars, http/https); optional `user_ref`, `device` (strings ≤250) | `{telemetry_id, score, severity, findings[], features{}}` |
| POST | `/api/analyze/email` | analyst | yes | `sender` (required), `reply_to`, `return_path`, `subject` (≤500), `body` (≤20,000), `attachments:[{name,size}]` (≤30); optional `user_ref`, `device` | same shape |
| POST | `/api/analyze/network` | analyst | yes | `source_ip`, `destination_ip`, `destination_port` (int 1–65535), `protocol` (TCP/UDP/ICMP); optional `bytes`, `connections`, `duration_seconds`, `user_ref`, `device` | same shape |
| POST | `/api/network/batch` | analyst | yes | `records`: array of 1–500 network records | `{processed, results[]}` |
| POST | `/api/network/upload` | analyst | yes | `text` (≤1.5 M chars), `format` (`csv` or `json`) | `{processed, results[]}` |

`/api/network/batch` is not used by the web page but is available. Batch and upload processing is all-or-nothing: an invalid record returns 400 naming the record number and nothing from the batch is kept.

Finding object: `{rule_id, explanation, points, evidence}`.

### 11.4 Incidents

| Method | Path | Min role | Body | Response |
|---|---|---|---|---|
| POST | `/api/incidents` | analyst | `title` (≤200), `severity` (Low/Medium/High/Critical), optional `description` (≤5000), `evidence_ids` (≤100 positive ints that must exist) | `{"id": n}` |
| POST | `/api/incidents/{iid}/update` | analyst | `action` plus the fields below | `{"ok": true}` |

`action` values: `note` (`note`), `status` (`status`: Open/Investigating/Resolved), `severity` (`severity`), `assign` (`user_id`: an active analyst or admin), `false_positive` (`value`: boolean), `evidence` (`telemetry_id`). An optional `note` (≤3000) can accompany any action. All require CSRF.

### 11.5 Administration (admin, CSRF required)

| Method | Path | Body | Response |
|---|---|---|---|
| POST | `/api/users` | `email`, `name`, `role`, `password` (12+ chars) | `{"id": n}` (409 if email exists) |
| POST | `/api/devices` | `name` (≤120), `posture`; optional `owner_id` (defaults to the caller) | `{"id": n}` |
| POST | `/api/devices/{did}/posture` | `posture` | `{"ok": true}` |
| POST | `/api/policies/{pid}` | `min_role`, `trusted_device` (bool), `mfa` (bool), `max_risk` (0–100), `enabled` (bool) | `{"ok": true}` |
| POST | `/api/rules` | `kind`, `field` (must be a known feature of that kind), `operator` (`eq`/`gte`/`contains`), `value` (≤80), `points` (0–100), `explanation` (≤250) | `{"id": n}` |
| POST | `/api/rules/{rid}/toggle` | `enabled` (bool) | `{"ok": true}` |
| POST | `/api/integrations` | `provider` (`virustotal`/`abuseipdb`), `api_key` (≤500; blank disables) | `{"enabled": bool}` |

### 11.6 Zero Trust and lookups

| Method | Path | Min role | CSRF | Body | Response |
|---|---|---|---|---|---|
| POST | `/api/access` | requester | yes | `resource_id` (int), `device_id` (int or null), `risk` (int 0–100, default 0), `otp` (string ≤6, default empty) | `{decision, reason, risk, decision_id, resource, content}` — `content` is `null` unless `decision` is `ALLOW` |
| POST | `/api/integrations/check` | analyst | yes | `provider`, `target` (URL for VirusTotal, IP for AbuseIPDB) | `{provider, result, note}` or `{provider, error, note}` |

Example access response (from the running application, user without MFA enrolled):

```json
{"decision": "VERIFY", "reason": "MFA is not enrolled for this account", "risk": 65,
 "decision_id": 1, "resource": "Demo Dashboard", "content": null}
```

---

## 12. Project Directory Structure

```text
CloudShield-AI/
├── CloudShield.py                     # The whole application (server, DB, detection, UI, CLI, self-tests)
├── CloudShield_AI_Project_Documentation.md   # This document
├── README.md                          # Short introduction, install, configuration, limitations
├── requirements.txt                   # fastapi, uvicorn, python-dotenv (version ranges)
├── .env.example                       # Template of configuration variables (no values)
├── .gitignore                         # Excludes .env, databases, keys, caches
├── LICENSE                            # MIT
├── .github/workflows/tests.yml        # CI: Python 3.10 and 3.13, runs both test commands
├── tests/
│   └── test_app.py                    # 20 HTTP, startup and command-line tests
└── docs/
    ├── ARCHITECTURE.md                # Short architecture and decision-order summary
    ├── SECURITY.md                    # Review findings and what was changed
    ├── TESTING.md                     # Test record (see note in section 13.4)
    └── screenshots/                   # 4 screenshots taken from the running app (synthetic data)
```

Created at run time and **not** in git: `CloudShield.sqlite3` (and journal files), `.env`, `.venv/`.

Inside `CloudShield.py` the main parts are listed in `docs/ARCHITECTURE.md`; function names mentioned in this document can be searched for directly.

---

## 13. Testing and Validation

### 13.1 Existing tests

| Suite | Command | Count | What it covers |
|---|---|---|---|
| Built-in self-test | `python CloudShield.py --test` | 18 checks | URL/email/network feature detection; whole-word matching; RFC 6238 vectors; TOTP replay rejection; rule scoring and 0–100 bounds; correlation completeness; password verification; Zero Trust ALLOW / VERIFY / DENY (risk, role, blocked device); server-observed risk; audit chain integrity; admin password not reset on restart. Uses a temporary database. |
| HTTP tests | `python -m unittest discover -s tests -v` | 15 | Login failure, audit and rate limit (10 then 429); cookie flags and CSP; logout; anonymous refusal; CSRF, Origin and Host checks; role restrictions and requester data scoping; invalid-input handling (400/413, no 500); SQL-injection text; the three analysers and CSV upload; full incident lifecycle; TOTP needed for ALLOW and replay rejected; MFA guess lockout (429); DENY paths; client cannot lower observed risk; user without MFA told so; integrations off by default |
| Command-line tests | same command | 5 | `--test` runs; weak or missing first-run password refused; `--set-password` and `--setup-mfa`; legacy demo password blocks startup; server starts and never prints the password |

### 13.2 Results actually obtained

| Environment | Result |
|---|---|
| Original prototype's self-tests, before any change | 11/11 passed |
| Development sandbox, Python 3.13, with a temporary Starlette-based stand-in for FastAPI | 18/18 and 20/20 passed |
| Headless Chromium against the running app: login, all 15 pages, URL analysis, `ALLOW` with a TOTP code, incident creation and note, logout | Passed (script not kept in the repository) |
| **GitHub Actions, real FastAPI**, Python 3.10 (FastAPI 0.162.5) and 3.13 (FastAPI 0.168.2), on commit `a40df3a` | Both jobs succeeded: install, `--test` (18/18), and `unittest` (20 tests, OK) |

### 13.3 Security testing performed

Manual probes and the tests above covered: login brute-force limit, MFA guessing limit, TOTP replay, CSRF token, Origin and Host checks, role-based access and per-user data filtering, SQL-injection text, malformed and oversized input, rejection of anonymous requests, client-supplied risk tampering, blocked-device handling, secret scanning of git history (patterns for GitHub tokens, AWS keys, private keys; none found) and a check that no database or `.env` file is tracked.

**Not done:** no independent penetration test, no automated vulnerability scanner, no dependency vulnerability audit, no fuzzing, no load or concurrency testing, no test of the live VirusTotal / AbuseIPDB calls, no test with a phone authenticator app (codes are validated against RFC vectors), and no testing on Windows or macOS.

### 13.4 Notes and limitations of the test record

- `docs/TESTING.md` still says real FastAPI had not been tested. That is now **outdated**: the CI run above used real FastAPI. (This documentation task did not modify existing files, so the statement is left as is.)
- The browser UI check was run in the sandbox against the stand-in server; the CI does not run a browser test.
- The test files use temporary databases and random credentials; none are stored.

---

## 14. Limitations and Future Scope

### 14.1 Current limitations

**Product and design**
- Educational prototype for localhost; not a production security tool and not independently reviewed.
- Detection is simple and rule-based; see 5.7 for specific blind spots.
- Telemetry is linked to users and devices only when an analyst supplies `user_ref` / `device` through the API; the UI forms do not.
- Device posture is whatever an admin sets; there is no device attestation. A user can present any device registered to them from any computer.
- No automated response. Decisions are recorded, nothing is blocked.

**Security**
- No HTTPS; cookie is not `Secure`.
- MFA is not required at sign-in, only for protected resources.
- MFA secrets and saved API keys are stored in plaintext in SQLite.
- Rate limits and lockouts are in memory per process and reset on restart; login limiting is by IP address only.
- The audit chain can be rebuilt by anyone with write access to the database file.
- No web screen for password change, MFA enrolment, or deactivating users.
- Inline styles are permitted by the CSP.
- One 8-hour session length, no idle timeout, no "sign out everywhere" in the UI.

**Operations**
- Single process, single SQLite file; no backups, migrations framework, logging configuration or metrics.
- Listens on localhost only (section 10).

### 14.2 Security observations made during this review

These are findings about the **current code**; none were changed because this task was documentation-only.

| # | Observation | Impact |
|---|---|---|
| 1 | Any analyst can submit an analysis with `user_ref` set to another person's email (or a device name). A high-scoring event then raises that person's *observed risk* for 24 hours and can cause `DENY`. | Analysts can deny access to others (a trust assumption on the analyst role, undocumented elsewhere) |
| 2 | `GET /api/summary` returns **global** counts (users, devices, telemetry, incidents, decisions) and severity totals to any signed-in user, including requesters. | Minor information disclosure |
| 3 | TOTP code is consumed even when the final decision is `DENY`. | Minor usability; arguably acceptable |
| 4 | Login throttling is keyed on the connecting address. Behind a proxy or tunnel all users share one address. | Shared lockout, or no effective per-user limit |
| 5 | MFA secrets and API keys in plaintext in the database; the database file is the crown jewel. | Compromise of the file exposes them |
| 6 | `CloudShield.py` begins with the `#!/usr/bin/env python3` line **twice** (lines 1–2). | Cosmetic; harmless |
| 7 | Detection gaps: `www.`-prefixed shortener hosts; documentation IP ranges treated as private. | Missed detections |
| 8 | Unknown FastAPI validation errors (for example non-numeric `{iid}`) use FastAPI's default error format rather than `{"error": …}`. | Inconsistent error shape |

No hard-coded credentials, API keys, MFA secrets or personal data were found in the repository or its git history.

### 14.3 Realistic future improvements

1. TOTP at sign-in and in-browser MFA enrolment, password change and user deactivation.
2. Encrypt secrets at rest (for example with a key from the environment) and add a key-rotation note.
3. Deployment settings for Option A: configurable bind address and allowed host, HTTPS behind a reverse proxy, `Secure` cookie, trusted-proxy client IP, with tests for each.
4. Move to a client-server database (for example PostgreSQL) if more than light use is expected; add migrations and backups.
5. Link telemetry to users and devices by foreign key; restrict who may tag `user_ref`.
6. Audit-verification screen and periodic anchoring of the chain head outside the database.
7. Improve rules: registrable-domain handling for shorteners, better IP-range logic, rule editing and versioning.
8. Optional lightweight statistical features (for example anomaly baselines for network volume) kept clearly secondary to rules and always accompanied by an explanation.
9. Split `CloudShield.py` into modules once the feature set stabilises; add browser tests to CI.
10. Dependency pinning and automated vulnerability scanning.

---

## 15. Conclusion

CloudShield AI shows, in one readable file, how explainable rule-based detection, correlation, incident handling and a Zero Trust access decision can fit together. Its technical contribution is the end-to-end chain: every score carries its reasons; analysis results can influence a later access decision on the server; and the decision, the incident work and administrative changes all leave tamper-evident audit entries. The security hardening done in this version (no hard-coded credentials, safe admin initialisation, real TOTP with replay and lockout protection, server-enforced risk, CSRF/Origin/Host checks, strict input validation) is backed by an automated test suite that passes in CI on real FastAPI.

Its practical applications are teaching, demonstration and as a base for further experiments. It should be used on a local machine with synthetic data. Moving to a shared central server (Option A) is feasible because users, roles, sessions and shared storage already exist, but it needs the deployment work listed in section 10.3, particularly HTTPS and secure network access, before it is used beyond a single trusted machine.
