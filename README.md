# ShopMart — Login Application

A Flask login service with server-rendered pages (register, log in, dashboard) and a small JSON API. It's built to be secure by default: the app **refuses to start** with an unsafe configuration. Security findings and their remediation are tracked in [`SECURITY_AUDIT_REPORT.md`](SECURITY_AUDIT_REPORT.md).

## Requirements

- Python 3.12+
- SQLite (bundled with Python)

## Quick start (local development)

```bash
python -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt

cp .env.example .env
# Generate a secret key and paste it into .env as SECRET_KEY=...
python -c "import secrets; print(secrets.token_hex(32))"

flask --app app init-db                 # create the database (instance/users.db)
flask --app app create-admin <name>     # optional: prompts for a password (hidden)
flask --app app run                     # http://127.0.0.1:5000
```

`flask` reads `.env` automatically through `python-dotenv`. `.env` is git-ignored, so never commit it.

## Production

```bash
export APP_ENV=production
export SECRET_KEY=...          # from your secret manager, at least 32 random characters
export DB_PATH=/var/lib/shopmart/users.db
export TRUSTED_PROXY_HOPS=1    # number of reverse proxies in front of the app

gunicorn -w 4 -b 127.0.0.1:8000 "app:create_app()"
```

- Put the app behind a reverse proxy or load balancer that terminates **TLS**.
- With `APP_ENV=production` the app forces HTTPS (308 redirect, except `/health`), sends HSTS, uses `Secure` + `HttpOnly` + `SameSite=Lax` `__Host-` cookies, and **refuses to start if debug mode is requested**.
- Never use `flask run` or `python app.py` in production. They start the development server.
- Schedule `flask --app app purge-history` (e.g. daily) to apply data retention.
- The per-IP rate limiter is in memory and per worker. For several instances, also rate-limit at the proxy or in a shared store (e.g. Redis). Account lockout is stored in the database and is already shared.

## Configuration

All configuration comes from environment variables. [`.env.example`](.env.example) lists every option, with placeholders only.

| Variable | Default | Purpose |
|---|---|---|
| `SECRET_KEY` | **required** | Signs session cookies. ≥ 32 random characters. Placeholder values are rejected. |
| `APP_ENV` | `production` | `production` or `development`. Production enables HTTPS enforcement and forbids debug. |
| `DB_PATH` | `instance/users.db` | SQLite file. Created with `0600` permissions in a `0700` directory. |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | unset | Bootstrap an administrator at startup (set both or neither). |
| `ADMIN_RESET_PASSWORD` | `false` | When `true`, sets the existing admin's password to `ADMIN_PASSWORD`. |
| `FLASK_DEBUG` | `false` | Enables the debugger **only** outside production. |
| `SESSION_COOKIE_SECURE` | `true` | Send the session cookie over HTTPS only. |
| `FORCE_HTTPS` | `true` in production | Redirect HTTP to HTTPS and send HSTS. |
| `SESSION_IDLE_MINUTES` / `SESSION_ABSOLUTE_HOURS` | `30` / `8` | Session timeouts (enforced server-side). |
| `RATE_LIMIT_ENABLED` | `true` | Per-IP rate limiting. |
| `LOGIN_RATE_LIMIT` | `10` | Login attempts per IP per minute. |
| `REGISTER_RATE_LIMIT` | `5` | Registrations per IP per hour. |
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCKOUT_MINUTES` | `5` / `15` | Lockout per account after repeated failures. |
| `TRUSTED_PROXY_HOPS` | `0` | Enables `ProxyFix` for that many proxies (correct client IPs). |
| `LOGIN_HISTORY_RETENTION_DAYS` | `90` | Retention for login history. |
| `EXPOSE_API_INDEX` | `false` | Serve the `/api` endpoint list. |
| `MAX_CONTENT_LENGTH` | `16384` | Maximum request body size in bytes. |

## Administrator accounts

No account exists by default. There are no built-in credentials. Create an administrator in one of two ways:

1. **CLI (recommended):** `flask --app app create-admin <name>`. The password is prompted for and never echoed.
2. **Environment, for automated deployments:** set `ADMIN_USERNAME` and `ADMIN_PASSWORD` for one start, then remove `ADMIN_PASSWORD` from the environment. On later starts an existing admin is never silently overwritten (use `ADMIN_RESET_PASSWORD=true` for that). The app also won't take over a regular user with the same name.

Passwords must be 12-128 characters, use at least three of lowercase, uppercase, digits and symbols, not be a common password, and not contain the username. A weak `ADMIN_PASSWORD` stops the app from starting.

Other commands:

```bash
flask --app app set-password <name>    # reset a password, re-enable the account, revoke its sessions
flask --app app purge-history          # apply retention to history, lockouts and expired sessions
flask --app app init-db                # create or migrate the schema
```

### Upgrading a v1 database

Version 1 seeded an `admin` account with a hard-coded password (`[REDACTED]`). The first time this version starts against a v1 database, that account is **disabled** and its password is replaced with an unknown random value. To use it again, run `flask --app app set-password admin` or provision it with `ADMIN_USERNAME=admin` and `ADMIN_PASSWORD`. v1 also wrote a `.secret_key` file next to the code. It's no longer used and can be deleted once `SECRET_KEY` is set. Existing v1 sessions become invalid.

## API

All endpoints accept and return JSON (`Content-Type: application/json` is required). Unknown fields and fields that aren't strings are rejected with `400`.

| Method & path | Body | Responses |
|---|---|---|
| `GET /health` | – | `200 {"status":"ok"}` · `503` |
| `POST /api/register` | `username`, `password`, optional `full_name`, `email` | `201` · `400` · `409` · `413` · `415` · `429` |
| `POST /api/login` | `username`, `password` | `200` · `400` · `401` · `415` · `429` |

## Running the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The suite (`tests/test_app.py`) covers the health endpoint, registration validation, secure login (including SQL-injection payloads, lockout and rate limiting), CSRF, session expiry and revocation, admin provisioning through the environment and the CLI, the v1 database migration, configuration safety and security headers. Tests use temporary databases and random throw-away passwords. They never read your `.env`.

CI (`.github/workflows/security.yml`) runs the tests, `pip-audit` and `bandit` on every push. Dependabot proposes weekly dependency updates.
