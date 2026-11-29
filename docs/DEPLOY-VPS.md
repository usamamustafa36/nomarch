# Deploying to a VPS (multi-org production)

The stack: Postgres + FastAPI backend (:8000) + Gemini gateway (:8100) +
Next.js dashboard (:3000), all behind Caddy with automatic Let's Encrypt HTTPS.

## 1. Prerequisites

- A VPS (2 GB RAM is enough to start) with Docker + Docker Compose installed.
- Three DNS A records pointing at the VPS IP:
  - `app.yourdomain.com` — the dashboard
  - `api.yourdomain.com` — the backend (Windows agents enroll and report here)
  - `gw.yourdomain.com` — the gateway (agents + the browser call Gemini services here)
- A Gemini API key (https://aistudio.google.com/apikey) for autonomous
  self-healing. Each org can also store its own key later.

## 2. Configure

```bash
git clone <this repo> && cd Automate-Windows-Complince
cp .env.example .env
openssl rand -base64 32   # run three times: DB_PASSWORD, SECRET_KEY, ADMIN_API_KEY
openssl rand -base64 24   # GATEWAY_API_KEY
nano .env                 # fill in domains, secrets, admin login, Gemini key
```

`REQUIRE_LOGIN=true` is set in the compose file — every dashboard page needs a
signed-in user in production.

## 3. Launch

```bash
docker compose up -d --build
docker compose logs -f backend   # watch the seed: admin user + org keys
```

First start seeds the demo org and your superadmin account
(`ADMIN_EMAIL` / `ADMIN_PASSWORD`). Sign in at `https://app.yourdomain.com`.

## 4. Provision customer organizations

In the dashboard: **Organizations → Create organization**. Each org gets:
- its own **enrollment token** — put it in the Windows agent installer/config
- its own **API key** — used by that org's agents automatically after enrollment
- optional **per-org Gemini key** and a **self-healing on/off** toggle

Org users are added per org (role `org_admin` or `viewer`) and only ever see
their own organization's agents, runs, findings and repairs.

## 5. Point Windows agents at the server

Agents need only two values at install time:
- Server URL: `https://api.yourdomain.com`
- Enrollment token: the org's token

The register response hands them their org API key and the public gateway URL
(`https://gw.yourdomain.com`) automatically.

## 6. Operations

- **Backups**: `docker compose exec postgres pg_dump -U compliance compliance | gzip > backup.sql.gz`
  (cron it nightly; also back up `policies/` — self-healing rewrites files there).
- **Upgrades**: `git pull && docker compose up -d --build`.
- **Schema changes** (Alembic): the backend runs `alembic upgrade head` on
  startup, so pulling a release with new migrations upgrades the live database
  in place — no recreate, existing tenant data preserved. To add a schema
  change during development: edit the models in `app/database.py`, then
  `DATABASE_URL=... alembic revision --autogenerate -m "what changed"`, review
  the generated file in `alembic/versions/`, and commit it. Migrations use
  batch mode so they work on SQLite (dev) and Postgres (prod) alike. Roll back
  one step with `alembic downgrade -1`. A database created before Alembic was
  introduced is auto-adopted (stamped) on first startup — recreate it once if
  it predates the current schema baseline.
- **Audit**: every login, org change, remediation and self-heal repair is in
  the Audit Log page (superadmin sees all orgs via `/v1/admin/audit`).

## Security notes

- All three hostnames are TLS-terminated by Caddy; agents never send API keys
  over plain HTTP.
- The browser never sees backend keys: server-side proxy injects them, and the
  login session is an httpOnly cookie.
- Generated and self-healed PowerShell scripts pass a static validator
  (cmdlet allowlist + banned patterns) before they can be deployed to agents.
- Set a strong `ADMIN_PASSWORD`; the seeded superadmin can create all other
  users.
