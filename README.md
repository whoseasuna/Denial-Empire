# Denial Empire — Instagram Multi-Account Panel (self-hosted)

A small self-hosted FastAPI web app + REST API for managing several Instagram accounts through
[instagrapi](https://github.com/adw0rd/instagrapi). Sessions are encrypted at rest with Fernet;
passwords and verification codes are never stored or logged. Public registration gives every user a
private workspace with login/signup, account connection, actions, bulk queue, daily limits and history.
Intended for personal / small-team use. See `CLOUDFLARE_GUIDE.md` for free Cloudflare hosting.

> ## ⚠️ RISK DISCLAIMER
>
> **This application uses instagrapi, an unofficial/private Instagram API. Automating likes,
> comments, follows, story votes, etc. can trigger Instagram's risk controls, rate limits,
> checkpoints, or permanent suspension of your accounts. You assume all risk.** Use reputable
> per-account proxies, respect daily limits, and do not use this for spam. The authors of this
> project and instagrapi are not affiliated with Meta/Instagram.

## Files

```
/app
  main.py            FastAPI app + routers (auth, accounts, actions, jobs)
  instagram.py       instagrapi wrapper (login/challenge, sessions, run_action)
  models.py          SQLAlchemy models: User, IGAccount (owner_id), ActionLog, Job
  crypto.py          Fernet encrypt/decrypt helpers
  static/index.html  Vibrant gradient/glass dashboard + login/signup (Alpine.js + Tailwind CDN)
  static/logo.jpg     Drop your logo here; the UI uses it automatically (optional)
  requirements.txt
  README.md
  CLOUDFLARE_GUIDE.md  Free Cloudflare Tunnel / DNS hosting guide
  check_signatures.py  Runtime verification of instagrapi method signatures
  render.yaml          Optional Render.com Blueprint (single web service)
```

## Install

Python 3.11+ is required (instagrapi 3.2.22 requires >=3.11).

```bash
cd /app
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

On Termux/Android, some compiled wheels (notably `pydantic-core` / `cryptography`) may need
Termux packages instead of pip builds, e.g. `pkg install python-cryptography python-bcrypt python-pillow python-pycryptodomex`,
then create the venv with `python3 -m venv --system-site-packages .venv`.

## Environment variables

| Variable | Meaning |
| --- | --- |
| `SECRET_KEY` | Secret used to HMAC-sign website session cookies. If omitted, a random key is generated once in `DATA_DIR/session_secret.key`. |
| `FERNET_KEY` | Base64 Fernet key (`python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`). If omitted, generated once in `DATA_DIR/fernet.key`. **Back it up** — losing it makes all sessions unreadable. |
| `PANEL_USERNAME`, `PANEL_PASSWORD` | First panel account created on first start. Password is bcrypt-hashed (max 72 bytes). Legacy `ADMIN_USERNAME` / `ADMIN_PASSWORD` still work. |
| `DATA_DIR` | Directory for SQLite DB and generated keys (default: `/app/data`). Created with private permissions. |
| `DATABASE_URL` | SQLAlchemy URL (default `sqlite:///$DATA_DIR/igpanel.db`). Render Postgres `postgres://...` / `postgresql://...` strings are accepted and pinned to psycopg2 automatically. |
| `SESSION_SECURE` | Set to `1` to require HTTPS for cookies (recommended behind a TLS reverse proxy). |
| `DEFAULT_DELAY_MIN`, `DEFAULT_DELAY_MAX` | Defaults for the randomized per-action delay in seconds (2 and 8). |
| `DEFAULT_DAILY_LIKE_LIMIT`, `DEFAULT_DAILY_COMMENT_LIMIT`, `DEFAULT_DAILY_FOLLOW_LIMIT` | Default daily caps (200 / 50 / 30); adjustable per account in the UI. |

Example:

```bash
export SECRET_KEY="$(python -c 'import secrets; print(secrets.token_urlsafe(48))')"
export FERNET_KEY="$(python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
export PANEL_USERNAME=panel_owner
export PANEL_PASSWORD='choose-a-strong-password'
```

## Run

```bash
uvicorn main:app --host 127.0.0.1 --port 8000
```

Open <http://127.0.0.1:8000/>. The entry page explains what the panel does and offers **Login** and
**Signup** tabs. You can register from the signup tab or sign in with the first panel account.
Bind to localhost and put it behind an authenticated reverse proxy with TLS if you need remote
access. Bulk jobs are processed by an in-process asyncio queue — run a **single** uvicorn worker,
otherwise each worker would have its own queue.

## Private workspaces

* `POST /api/auth/register` is public. Usernames must be 3–150 characters (`A–Z`, `a–z`, `0–9`,
  `.`, `_`, `-`); passwords must be at least 8 characters and at most 72 **bytes** (bcrypt limit).
  A successful registration sets the same HttpOnly session cookie as login.
* Each registered user only sees and operates **their own** Instagram accounts, action history and
  bulk jobs. Accounts are assigned `owner_id` when added. Attempts to use another account id return
  a generic 404.
* The first panel account username is reserved, so public users cannot claim it. Older databases
  are migrated on startup: existing Instagram accounts are assigned to the first panel account and
  an `owner_id` index is added.

To use your own logo, save it as `static/logo.jpg`. The entry page and dashboard switch to it
automatically; if the file is missing, a gradient **DE** mark is shown instead.

For a public deployment, set `SESSION_SECURE=1` behind HTTPS and use strong `SECRET_KEY` /
`FERNET_KEY` values. Registration is intentionally open — add rate limiting at your reverse proxy
if you expect abuse.

## Hosting on Render.com (frontend + backend together)

The included `render.yaml` is a Blueprint with **one Python web service** and **one managed Postgres
database**. That single service serves the frontend at `/`, the REST API at `/api`, static assets at
`/static`, and the health check at `/health` — no separate frontend deploy is needed. Render gives
you one public HTTPS URL that works for both. Secrets are marked `sync: false`, so Render asks you
to fill them in the dashboard.

### Option A — Blueprint (fastest)

1. Push this folder to a GitHub repository (`main` branch). **Do not commit** `data/`, `.venv/`,
   `*.db` or key files; keep those in Render env vars / the managed database.
2. Render Dashboard → **New +** → **Blueprint** → connect the repo → **Apply**. This creates both
   `denial-empire` (web service) and `denial-empire-db` (Postgres).
3. When prompted, set `SECRET_KEY`, `FERNET_KEY`, `PANEL_USERNAME` and `PANEL_PASSWORD` to strong
   unique values (generate keys with the commands in the Environment variables section).
   `DATABASE_URL` is filled automatically from the Postgres database — do not overwrite it.
4. Set **Instance count = 1** (the bulk-job queue is in-process). Deploy and open the Render URL.

### Option B — Manual Web Service + Postgres

1. Render Dashboard → **New +** → **PostgreSQL** → create a database (same region as the web service)
   and copy its **Internal Connection String**.
2. Render Dashboard → **New +** → **Web Service** → connect the repo.
3. Settings:
   - **Runtime:** Python 3.11
   - **Build command:** `pip install -r requirements.txt`
   - **Start command:** `uvicorn main:app --host 0.0.0.0 --port $PORT`
   - **Health check path:** `/health`
   - **Instance count:** `1` (do not autoscale — each instance has its own job queue)
4. Add env vars (all of these, no quotes):

   | Key | Example / how to get it |
   | --- | --- |
   | `SECRET_KEY` | `python -c 'import secrets; print(secrets.token_urlsafe(48))'` |
   | `FERNET_KEY` | `python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())'` |
   | `PANEL_USERNAME` | your panel username |
   | `PANEL_PASSWORD` | strong password, max 72 bytes |
   | `SESSION_SECURE` | `1` (Render terminates TLS for you) |
   | `DATA_DIR` | `/app/data` |
   | `DATABASE_URL` | the Postgres **Internal Connection String** (`postgres://...` is accepted) |

5. Deploy, then visit `https://<your-service>.onrender.com`. The same URL serves the frontend and
   the API. Sign in with the first panel account or register your own workspace.

### What is saved, and why it survives redeploys

| Data | Stored in | Survives web-service redeploy? |
| --- | --- | --- |
| Website users, bcrypt password hashes | Postgres `users` table | Yes |
| Instagram usernames, proxies, limits, daily counters | Postgres `ig_accounts` table | Yes |
| Encrypted Instagram sessions (`enc_settings`) | Postgres `ig_accounts` table | Yes |
| Action history and bulk jobs | Postgres `actions` / `jobs` tables | Yes |
| Cookie signing key | `SECRET_KEY` env var | Yes, while unchanged |
| Session encryption key | `FERNET_KEY` env var | Yes, while unchanged |

A Render web service's filesystem is ephemeral, so SQLite in `/app/data` is **not** durable on the
free plan. The Blueprint therefore uses managed Postgres. `psycopg2-binary` is already in
`requirements.txt`, and the app converts Render's `postgres://` URL to the SQLAlchemy driver
automatically. Never put Instagram passwords, session blobs or verification codes in env vars or
logs — the app only needs the keys and panel credentials listed above.

The free Postgres plan expires; use a paid Postgres plan (or an external Postgres instance) for a
permanent deployment. The free web service also sleeps after inactivity — bulk jobs pause while it
is asleep, so use a paid plan or an external uptime ping for uninterrupted background work.

### Rehosting / moving to another Render account (keep both Instagram and website accounts)

The database and the two keys are the complete backup. Keep these three things together:

1. **Postgres database** — either point the new service at the same database, or restore a dump
   into a new database before the new service starts.
2. **`FERNET_KEY`** — must be identical, otherwise encrypted Instagram sessions cannot be decrypted
   and those accounts must be added again.
3. **`SECRET_KEY`** — must be identical, otherwise existing website login cookies become invalid
   (users only need to log in again; their accounts are not lost).

**Same database, new web service:** in the new service set `DATABASE_URL` to the existing database's
Internal Connection String and reuse the same `SECRET_KEY` / `FERNET_KEY`. Deploy. Both website
accounts and Instagram accounts are immediately available — no Instagram re-login is needed.

**New database:** dump the old database before deleting/migrating it, then restore it into the new
one. From your local machine (needs `pg_dump` / `pg_restore`, or use Render Shell):

```bash
# Use the External Connection String from Render for these commands.
pg_dump --format=custom --no-owner --no-privileges \
  "postgres://USER:PASSWORD@HOST:PORT/DBNAME?sslmode=require" > denial-empire.dump

# Point this at the NEW database, after it has been created.
pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname "postgres://USER:PASSWORD@NEW_HOST:PORT/NEW_DBNAME?sslmode=require" \
  denial-empire.dump
```

Then set the new service's `DATABASE_URL` to the restored database, reuse the same `SECRET_KEY` and
`FERNET_KEY`, and deploy. Verify by logging into the website and running **Refresh** on one
Instagram account.

**Moving an existing SQLite install to Postgres:** the app creates empty Postgres tables on first
start, so import your old SQLite data once before adding new accounts. Use a short one-off script
with two SQLAlchemy engines (`create_engine` for the SQLite URL and for the Postgres URL) to copy
the `users`, `ig_accounts`, `actions` and `jobs` rows with matching column names. Keep the same
`FERNET_KEY` so copied `enc_settings` values remain readable.

## How sessions and proxies work

* Adding an account calls `Client.login()` once. The resulting `client.get_settings()` dict
  (identical data to `dump_settings()`) is JSON-serialized, Fernet-encrypted and stored in
  `ig_accounts.enc_settings`. No password is written to the database.
* Every action calls `Client.set_settings()` (the in-memory equivalent of `load_settings()`),
  applies the account's `proxy` via the `Client(proxy=...)` constructor and waits a random
  2–8 seconds (configurable) before the request. instagrapi's own `delay_range` is set too.
* Proxies may be `http://user:pass@host:port`, `https://...`, `socks5://host:1080` or
  `socks5h://host:1080` (PySocks is installed by instagrapi). Use a dedicated, high-quality IP
  per account; shared/free proxies greatly increase checkpoints.
* If Instagram raises `ChallengeRequired` / `TwoFactorRequired` during login, the API responds
  with HTTP 202 and a `challenge_id`. Submit the emailed/SMS code to
  `POST /api/accounts/challenge/{challenge_id}`; the same device settings and proxy are reused.
  Some modern checkpoints (native/Bloks/auth-platform flows) **cannot** be solved with a code —
  complete them in the official Instagram app on a trusted device, then retry re-login with the
  same settings and IP.
* If `LoginRequired` occurs during an action the account is marked `expired` and a re-login
  button appears. `PleaseWaitFewMinutes` returns a 429 cooldown error; `RateLimitError` returns
  429 and is retried at most once. Daily limits are enforced per account with UTC-day counters.
* Logs contain action names, targets and error codes only. instagrapi's own logging is quieted and
  a redaction filter plus a stdout guard around login prevent passwords, session blobs and
  verification codes from being printed.

## REST API and curl examples

All `/api` routes except `/api/auth/login` and `/api/auth/register` require the website session
cookie (`-c/-b cookies.txt`). Account, history and job routes are scoped to the signed-in user.
JSON responses for Instagram actions look like `{"ok": true, "data": ...}` or
`{"ok": false, "error": {"error": "rate_limited", "message": "...", "retry_after_seconds": 60}}`.

```bash
BASE=http://127.0.0.1:8000

# Public registration (sets HttpOnly cookie and signs the new user in)
curl -c cookies.txt -X POST "$BASE/api/auth/register" \
  -H 'Content-Type: application/json' \
  -d '{"username":"new_user","password":"a-strong-password"}'

# Website login (sets HttpOnly cookie)
curl -c cookies.txt -X POST "$BASE/api/auth/login" \
  -H 'Content-Type: application/json' \
  -d '{"username":"panel_owner","password":"choose-a-strong-password"}'

curl -b cookies.txt "$BASE/api/auth/me"
curl -b cookies.txt -X POST "$BASE/api/auth/logout"

# Add an Instagram account (password is used once and never stored)
curl -b cookies.txt -X POST "$BASE/api/accounts" \
  -H 'Content-Type: application/json' \
  -d '{"username":"my_ig_user","password":"ig-password","proxy":"socks5://127.0.0.1:1080"}'

# If that returns 202 with a challenge_id, submit the code:
curl -b cookies.txt -X POST "$BASE/api/accounts/challenge/CHALLENGE_ID" \
  -H 'Content-Type: application/json' -d '{"code":"123456"}'

# List / switch / refresh / re-login / delete
curl -b cookies.txt "$BASE/api/accounts"
curl -b cookies.txt -X POST "$BASE/api/accounts/1/switch"
curl -b cookies.txt -X POST "$BASE/api/accounts/1/refresh"
curl -b cookies.txt -X POST "$BASE/api/accounts/1/relogin" \
  -H 'Content-Type: application/json' -d '{"password":"ig-password"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/relogin" \
  -H 'Content-Type: application/json' -d '{"password":"ig-password","verification_code":"123456"}'
curl -b cookies.txt -X PATCH "$BASE/api/accounts/1/limits" \
  -H 'Content-Type: application/json' \
  -d '{"daily_like_limit":200,"daily_comment_limit":50,"daily_follow_limit":30}'
curl -b cookies.txt -X DELETE "$BASE/api/accounts/1"

# Single actions (all POST /api/accounts/{id}/actions/{action})
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/like_post" \
  -H 'Content-Type: application/json' -d '{"target":"https://www.instagram.com/p/CxyzABC/"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/unlike_post" \
  -H 'Content-Type: application/json' -d '{"target":"12345678901234567"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/comment" \
  -H 'Content-Type: application/json' -d '{"target":"12345678901234567","text":"Nice!"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/follow" \
  -H 'Content-Type: application/json' -d '{"target":"some_user"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/unfollow" \
  -H 'Content-Type: application/json' -d '{"target":"1234567890"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/get_user_info" \
  -H 'Content-Type: application/json' -d '{"target":"some_user"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/get_user_stories" \
  -H 'Content-Type: application/json' -d '{"target":"1234567890"}'
# story_id must be the full "<media_pk>_<user_id>" form; get_user_stories returns those ids.
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/story_like" \
  -H 'Content-Type: application/json' -d '{"target":"2581281926631793076_1903424587"}'
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/story_unlike" \
  -H 'Content-Type: application/json' -d '{"target":"2581281926631793076_1903424587"}'
# poll_id comes from get_user_stories -> story.polls[].id; vote is a 0-based option index.
curl -b cookies.txt -X POST "$BASE/api/accounts/1/actions/story_poll_vote" \
  -H 'Content-Type: application/json' \
  -d '{"target":"2581281926631793076_1903424587","poll_id":"12345678901234567","vote":0}'

# Action history
curl -b cookies.txt "$BASE/api/actions?account_id=1"

# Bulk jobs (queue mode)
curl -b cookies.txt -X POST "$BASE/api/jobs" \
  -H 'Content-Type: application/json' \
  -d '{"account_id":1,"action":"like_post","targets":["12345678901234567","https://www.instagram.com/p/CxyzABC/"]}'
curl -b cookies.txt "$BASE/api/jobs"
curl -b cookies.txt "$BASE/api/jobs/JOB_ID"
curl -b cookies.txt "$BASE/api/actions/status/JOB_ID"   # alias used by the UI poller
```

## Current instagrapi limitations / runtime signature check

instagrapi follows Instagram's private endpoints and changes between releases. **Verify the
installed version at runtime** — this app does it automatically on startup via
`verify_installed_signatures()`, and you can print a full report with:

```bash
python check_signatures.py
```

Notes for the currently pinned version (3.2.22), verified against its source:

* `story_like(story_id, revert=False, mark_seen=True)`, `story_unlike(story_id)` and
  `story_poll_vote(story_id, poll_id, vote)` are the actual signatures. `vote` is a **0-based integer
  index**, not a label. `story_id` must be the full `pk_userid` id; `story_pk_from_url()` returns only
  the numeric pk, so this app expands it with `media_id()` when needed.
* `poll_id` is not returned by a dedicated endpoint here: it comes from
  `client.user_stories(user_id)[i].polls[j].id` (populated from Instagram's `poll_sticker.poll_id`).
  Use `GET .../actions/get_user_stories` to list story ids and poll ids.
* Login in 3.2.22 uses a Bloks/CAA flow with `login(username, password, relogin=False,
  verification_code="")`. Several checkpoint types (native/Bloks redirect/auth-platform) are
  *manual-only* and cannot be solved by `challenge_code_handler` / `challenge_resolve()`. The app
  surfaces them as a challenge prompt; finish them in the official app and retry with the same
  session/proxy.
* `get_settings()` / `set_settings()` are the in-memory equivalents of `dump_settings()` /
  `load_settings()` (which write/read JSON files). We encrypt the `get_settings()` dict so no
  plaintext session file is created. Old sessions may need `override_app_version=True` (set by
  `make_client`) to avoid app-version mismatch warnings.
* Session durability is not guaranteed: Instagram may invalidate a session at any time, and daily
  limits here are local counters, not Instagram's own limits.
