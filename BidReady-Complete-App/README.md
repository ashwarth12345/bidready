# BidReady — runnable application package

This package turns the existing BidReady tender-checklist concept into a small server-backed web application.

## Included
- Account registration and sign-in (PBKDF2 password hashes)
- SQLite persistence for users, projects and requirements
- Per-user project access checks
- CSRF protection on POST forms
- Basic security response headers
- Requirement checklist and manual review status
- Document attachments (20 MB maximum; extension allowlist)
- CSV readiness report export
- Pricing page showing the proposed $19 / $49 offers

## Run on Windows 11
1. Extract the ZIP.
2. Install Python 3.11+ if needed.
3. Double-click `run_windows.bat`.
4. Open http://127.0.0.1:5000

The first run installs Flask into a local virtual environment and starts the app.

## Important production gaps — do not skip
This is a functional local/server application package, not yet a production-hosted SaaS:
- Payment processing is intentionally disabled. No merchant account or payment credentials were provided. Never unlock paid access from a browser redirect; integrate a provider's signed server webhook and verify each transaction server-side.
- Email verification, password reset, rate limiting, backups, malware scanning, audit logs and managed hosting still need configuration.
- Uploaded files are stored on the server disk. For production, use private object storage, strict download authorization, malware scanning, retention controls and backups.
- The app uses a local SQLite database. For multi-instance production hosting, migrate to managed PostgreSQL and persistent storage.
- Set a long random `BIDREADY_SECRET_KEY` in the hosting environment. Set `COOKIE_SECURE=1` behind HTTPS.
- Configure HTTPS, domain, monitoring and database backups before inviting customers.

## Product limitation
BidReady records user-entered tender requirements and user-marked review status. It does not interpret tender documents, inspect file contents, certify legal compliance, determine eligibility, validate signatures or guarantee award.

## Data
Runtime database and uploads are created in `data/`. Back up this folder securely. Do not commit it to source control.
