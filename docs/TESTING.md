# Testing record

Environment: Linux, Python 3.13, Starlette 1.7.0 and Uvicorn.

## Important: real FastAPI has not been tested

FastAPI could not be installed where these changes were made. The application was run through a small temporary stand-in that maps the few FastAPI features it uses onto Starlette. The stand-in is not part of this repository. Run both test commands after `pip install -r requirements.txt`, or let the included GitHub Actions workflow do it (it has not run yet).

## Results with the stand-in

| Check | Result |
|---|---|
| Original prototype's own self-tests (before changes) | 11/11 passed |
| `python CloudShield.py --test` | 18/18 passed |
| `python -m unittest discover -s tests` | 20/20 passed |
| Headless Chromium: sign in, 15 pages, URL analysis, `ALLOW` with TOTP, create and update incident, sign out | Passed (run separately; script not included) |

## Not tested

- Real FastAPI (see above), Windows, macOS, and Python versions other than 3.13 (3.11 and 3.12 were syntax-checked only).
- Live VirusTotal and AbuseIPDB lookups.
- An authenticator phone app (codes were checked against RFC 6238 test vectors).
- Load or concurrency, and dependency vulnerability scanning.
