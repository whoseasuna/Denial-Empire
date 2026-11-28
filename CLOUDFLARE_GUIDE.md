# Cloudflare hosting guide + key setup

## Important first

Cloudflare **Pages** is static-only and Cloudflare **Workers** does not run a full Python FastAPI app
with SQLite and `instagrapi`. So do **not** try to upload this folder to Cloudflare Pages.

Use one of these free approaches:

1. **Cloudflare Tunnel** — best if you have an always-on computer/VPS/Termux device.
2. **Cloudflare DNS proxy in front of Render** — best if the Python app runs on Render free.
3. **Cloudflare Worker reverse proxy** — optional, advanced, free-tier limits apply.

All three keep the Python backend running elsewhere while Cloudflare provides HTTPS, DNS and a clean
public URL.

---

# 1. Generate the keys first

You need two different secrets:

| Variable | What it protects |
| --- | --- |
| `SECRET_KEY` | Signs the website login cookie |
| `FERNET_KEY` | Encrypts Instagram session settings at rest |

Generate them:

```bash
python -c "import secrets; print(secrets.token_urlsafe(48))"
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Example output shape:

```text
SECRET_KEY=xY9...  (random URL-safe text)
FERNET_KEY=gAAAAAB...  (base64 Fernet key)
```

Save both in a password manager. **Back up `FERNET_KEY`** — if you lose it, saved Instagram sessions
cannot be decrypted and accounts must be added again. Keep `SECRET_KEY` unchanged too, so website
logins keep working when you move or rehost the app.

Also choose:

```text
PANEL_USERNAME=your_panel_username
PANEL_PASSWORD=a-strong-password
```

`PANEL_PASSWORD` must be 72 bytes or less.

If you cannot generate `FERNET_KEY` locally, deploy first, open the host's Shell tab (for example
Render Shell), run the Fernet command there, copy the output into the environment variable, then
redeploy **before adding Instagram accounts**.

---

# 2. Add your logo

Save your image as:

```text
static/logo.jpg
```

The entry page and dashboard use it automatically. If the file is missing, the site shows a gradient
`DE` mark instead, so there is no broken image.

After adding/changing the logo, restart/redeploy the app.

---

# 3. Option A — Cloudflare Tunnel (free, recommended)

Use this when the Python app runs on your own always-on machine.

## Step A1 — Prepare Cloudflare

1. Create a Cloudflare account: <https://dash.cloudflare.com/sign-up>
2. Add your domain (free plan is fine) or use a Cloudflare-generated subdomain.
3. Install `cloudflared`:
   - Linux: <https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/install-and-setup/installation/>
   - Termux/Android: install the official `cloudflared` binary for `aarch64` if available in your package source.

## Step A2 — Log in and create a tunnel

```bash
cloudflared tunnel login
cloudflared tunnel create denial-empire
```

Copy the tunnel UUID from the output.

## Step A3 — Create `config.yml`

Example:

```yaml
tunnel: PASTE_YOUR_TUNNEL_UUID_HERE
credentials-file: /path/to/.cloudflared/PASTE_YOUR_TUNNEL_UUID_HERE.json

ingress:
  - hostname: panel.yourdomain.com
    service: http://127.0.0.1:8000
  - service: http_status:404
```

Replace:

- the UUID
- the credentials path
- `panel.yourdomain.com`

## Step A4 — Route DNS

```bash
cloudflared tunnel route dns denial-empire panel.yourdomain.com
```

This creates the DNS record automatically.

## Step A5 — Run the app

From the extracted project folder:

```bash
export SECRET_KEY="paste-your-secret-key"
export FERNET_KEY="paste-your-fernet-key"
export PANEL_USERNAME="your_panel_username"
export PANEL_PASSWORD="your-strong-password"
export SESSION_SECURE=1
export DATA_DIR="./data"
export DATABASE_URL="sqlite:///./data/igpanel.db"

uvicorn main:app --host 127.0.0.1 --port 8000
```

## Step A6 — Run the tunnel

In another terminal:

```bash
cloudflared tunnel run denial-empire
```

Open:

```text
https://panel.yourdomain.com
```

Health check:

```text
https://panel.yourdomain.com/health
```

Expected response:

```json
{"ok": true}
```

---

# 4. Option B — Render frontend + backend + Cloudflare DNS proxy

Use this if you want Render to serve both the frontend and the Python backend. One Render web
service serves `/` (frontend), `/api` (backend), `/static` and `/health`. Cloudflare only adds your
domain, HTTPS and caching in front of it.

## Step B1 — Deploy the web service and database

1. Extract the zip.
2. Push the folder contents to GitHub. `main.py` and `render.yaml` must be at repo root.
3. Render → **New +** → **Blueprint** → connect the repo → **Apply**. This creates one web service
   and one managed Postgres database.
4. Fill in:

```text
SECRET_KEY
FERNET_KEY
PANEL_USERNAME
PANEL_PASSWORD
SESSION_SECURE=1
```

`DATABASE_URL` is filled automatically from the Postgres database. `psycopg2-binary` is included,
and Render's `postgres://` connection string is converted automatically, so no manual DB setup is
needed.

5. Keep **Instance count = 1** (the bulk-job queue is in-process).
6. Deploy and note your Render URL, for example:

```text
https://denial-empire.onrender.com
```

## Step B2 — Add Cloudflare DNS

In Cloudflare DNS:

| Type | Name | Target | Proxy |
| --- | --- | --- | --- |
| CNAME | `panel` | `denial-empire.onrender.com` | Proxied / orange cloud |

Result:

```text
https://panel.yourdomain.com
```

## Step B3 — SSL mode

Cloudflare Dashboard → SSL/TLS → Overview → Encryption mode:

```text
Full (Strict)
```

Render already provides HTTPS, so Full Strict is safe.

## Step B4 — Persistence and rehosting

The Blueprint stores website users, Instagram accounts, encrypted sessions, history and jobs in
Postgres, so all of them survive web-service redeploys. Free Render filesystems are temporary, so
do **not** rely on SQLite at `/app/data` for a permanent install; the free Postgres database also
expires, so switch to a paid Postgres plan (or external Postgres) for long-term hosting.

Keep these three things together as your backup:

1. The Postgres database (or a `pg_dump` of it).
2. `FERNET_KEY` — without the exact same key, saved Instagram sessions cannot be decrypted.
3. `SECRET_KEY` — without it, website login cookies become invalid.

When rehosting, point the new web service at the same database (or restore the dump into a new
database before deploying) and reuse the same `SECRET_KEY` and `FERNET_KEY`. Both Instagram accounts
and website accounts come back without adding accounts again.

```bash
pg_dump --format=custom --no-owner --no-privileges \
  "postgres://USER:PASSWORD@HOST:PORT/DBNAME?sslmode=require" > denial-empire.dump

pg_restore --clean --if-exists --no-owner --no-privileges \
  --dbname "postgres://USER:PASSWORD@NEW_HOST:PORT/NEW_DBNAME?sslmode=require" \
  denial-empire.dump
```

Verify after rehosting: `/health` returns `{"ok": true}`, login works, and one Instagram account
passes **Refresh**.

---

# 5. Option C — Cloudflare Worker reverse proxy (optional)

This is only needed if you want a Worker URL in front of a backend you already host.

`wrangler.toml`:

```toml
name = "denial-empire-proxy"
main = "src/index.js"
compatibility_date = "2026-01-01"

[vars]
ORIGIN_HOST = "denial-empire.onrender.com"
```

`src/index.js`:

```js
export default {
  async fetch(request, env) {
    const origin = env.ORIGIN_HOST;
    const url = new URL(request.url);
    url.host = origin;
    url.protocol = "https:";

    const headers = new Headers(request.headers);
    headers.set("Host", origin);
    headers.set("X-Forwarded-Proto", "https");

    return fetch(url, {
      method: request.method,
      headers,
      body: request.body,
      redirect: "manual"
    });
  }
};
```

Deploy:

```bash
npm install -g wrangler
wrangler login
wrangler deploy
```

Keep `SESSION_SECURE=1` on the backend so cookies are sent only over HTTPS.

---

# 6. Verify every function

After hosting, go through this checklist:

1. **Health**
   - Open `/health`
   - Must return `{"ok": true}`

2. **Entry page**
   - Shows what the panel does.
   - Shows **Login** and **Signup** tabs.
   - Your logo appears if `static/logo.jpg` exists.

3. **Signup**
   - Create a user.
   - You should be signed in automatically.

4. **Login / logout**
   - Log out, then log in again with the same account.

5. **Add Instagram account**
   - Add username/password and optional proxy.
   - If Instagram asks for verification, enter the code in the presented box.

6. **Single actions**
   - Run `get_user_info` first (read-only test).
   - Then test like/comment/follow on a target you own.

7. **Stories**
   - Use `get_user_stories`.
   - Click a story id or poll id to fill the form.

8. **Daily limits**
   - Change limits and save.

9. **Bulk queue**
   - Add 2–3 targets.
   - Confirm progress increases from `0/total` to `done` or `failed`.

10. **History**
   - Confirm successful and failed actions appear with error codes only.

11. **Refresh / re-login**
   - Refresh a healthy session.
   - If expired, re-login with the Instagram password.

12. **Logs**
   - Confirm no password, verification code or session blob appears in logs.

13. **Signature check**

```bash
python check_signatures.py
```

Exit code should be `0`.

---

# 7. Common errors and fixes

| Error | Meaning | Fix |
| --- | --- | --- |
| `401 unauthorized` | Login cookie missing/invalid or `SECRET_KEY` changed | Log in again; keep `SECRET_KEY` stable |
| `410 challenge_expired` | Verification challenge older than 10 minutes | Start login again |
| `429 cooldown` | Instagram asked to wait | Wait a few minutes |
| `429 rate_limited` | Instagram rate limit | Wait; reduce action volume |
| `429 daily_limit_exceeded` | Local daily limit reached | Increase the account limit or wait until UTC midnight |
| `login_required` | Session expired | Use Re-login |
| `Could not decrypt stored session` | `FERNET_KEY` changed or missing | Restore the old `FERNET_KEY` |
| Cloudflare `502` | Origin refused the connection | Check backend host/port and tunnel config |
| Cloudflare `521` | Origin/tunnel is down | Start the app and `cloudflared tunnel run` |
| Cookie not sticking | `SESSION_SECURE` mismatch | Use HTTPS and `SESSION_SECURE=1` |
| Blank page | CDN scripts blocked | Allow `cdn.tailwindcss.com` and `cdn.jsdelivr.net` |

---

# 8. Final reminder

Real Instagram login/actions can only be fully confirmed with real credentials and a trusted IP/proxy.
The app includes runtime signature checks, redacted logs, and local validation, but Instagram's private
API can still introduce checkpoints or rate limits outside the app's control.
