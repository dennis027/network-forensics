# Hosted demo: GitHub Pages + Render + Neon

This guide puts Tracehound on free hosting:

| Part | Where | URL |
|---|---|---|
| Frontend (Vue build) | GitHub Pages | `https://dennis027.github.io/network-forensics/` |
| API, task threads, Zeek/TShark/Suricata | Render **Web Service** (Docker runtime, free instance) | `https://network-forensics.onrender.com` |
| PostgreSQL 16 | Neon (free plan) | connection string in Render's `DATABASE_URL` |

The Docker Compose stack (`make up`, docs/DEPLOYMENT.md) is still the way to run Tracehound
on your own host. The hosted demo is built from the same code but has fewer isolation layers.
Read [Security trade-offs](#security-trade-offs) before putting real evidence on it.

## How the hosted version differs

| | Docker Compose | Hosted (Render) |
|---|---|---|
| Sign-in | Session cookie + CSRF (same origin via nginx) | Bearer sign-in token (`TRACEHOUND_AUTH_MODE=token`). The SPA is on another site, and its cookies would be third-party cookies, which Safari, Brave and Firefox block. |
| Tasks | Celery workers + Redis | Background threads in the API process (`TRACEHOUND_INPROCESS_TASKS=true`): one lane for analysis and detections, one for packet views, enrichment and retro-hunts |
| Analysis | Separate sandbox container: no network, read-only root fs, no capabilities, evidence mounted read-only | Same tools in the API container, as subprocesses with a stripped environment, a timeout and an address-space limit |
| Cache and throttles | Redis | Process-local memory (one gunicorn worker) |
| Evidence storage | Named Docker volume | The container's temporary disk. The demo capture is restored from the image on each start, but only if its SHA-256 matches the hash taken at acquisition. |
| Database | PostgreSQL container | Neon (`pg_trgm` is available there) |

What the hosted demo keeps: the chain of custody and the hash-chained audit log. A capture
restored after a restart is logged as a `restored` custody event followed by an integrity
verification.

## One-time setup

### 1. Neon

1. Create a project in **AWS US East 2 (Ohio)**. That is the region next to Render's Ohio
   region, where you create the Web Service.
2. Copy the **direct** connection string, the one whose host has no `-pooler`. Use it with
   `?sslmode=require`:
   `postgresql://USER:PASSWORD@ep-xxxx.us-east-2.aws.neon.tech/neondb?sslmode=require`.
   The pooled endpoint (PgBouncer in transaction mode) rejects the `options` startup
   parameter that sets `work_mem`, and it cannot hold server-side cursors. Tracehound copes
   with it (`DISABLE_SERVER_SIDE_CURSORS`, no `work_mem`), but one gunicorn process does not
   need a pooler.

### 2. Render: create a Web Service

In the Render dashboard choose **New → Web Service**, connect the GitHub repository
`dennis027/network-forensics`, and fill in:

| Field | Value |
|---|---|
| Name | `network-forensics` (gives `https://network-forensics.onrender.com` if the name is free) |
| Language / Runtime | **Docker** |
| Branch | `main` |
| Region | **Ohio (US East)**, next to the Neon database |
| Root Directory | *(leave empty: the repository root)* |
| Dockerfile Path | `./backend/Dockerfile.render` |
| Docker Build Context Directory | `.` |
| Docker Command | *(leave empty: the image starts `/app/deploy/render-start.sh`)* |
| Instance Type | **Free** |

Under **Advanced**:

| Field | Value |
|---|---|
| Health Check Path | `/api/health/` |
| Auto-Deploy | **Off**. CI deploys through the Deploy Hook after the tests pass (step 4). |
| Build Filters → Included Paths (optional) | `backend/**`, `deploy/**`, `demo/lab.pcap`, `.dockerignore` |

**Environment variables.** Add these under **Environment** (use **Generate** for the two
secrets):

| Key | Value |
|---|---|
| `DATABASE_URL` | the Neon connection string from step 1 |
| `DJANGO_SECRET_KEY` | **Generate**, or `python3 -c "import secrets; print(secrets.token_urlsafe(50))"` |
| `DEMO_ADMIN_PASSWORD` | **Generate**. This is the password of `admin` and `lead`, and it is not public. |
| `DJANGO_DEBUG` | `false` |
| `DJANGO_ALLOWED_HOSTS` | `.onrender.com` |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://dennis027.github.io` |
| `DJANGO_SECURE_COOKIES` | `true` |
| `DJANGO_ADMIN_ENABLED` | `false` |
| `TRACEHOUND_AUTH_MODE` | `token` |
| `TRACEHOUND_INPROCESS_TASKS` | `true` |
| `CORS_ALLOWED_ORIGINS` | `https://dennis027.github.io,http://localhost:5173` |
| `TRUSTED_PROXY_COUNT` | `1` |
| `DEMO_MODE` | `true` |
| `DEMO_PASSWORD` | `explore-the-capture` (public: it must equal `VITE_DEMO_PASSWORD` in `frontend/.env.ghpages`) |
| `EVIDENCE_MAX_BYTES` | `52428800` |
| `ANALYSIS_TOOL_TIMEOUT` | `600` |
| `SIGNIN_TOKEN_TTL_SECONDS` | `28800` |

The same settings are written down in `render.yaml`. You don't need that file when you
create the service by hand. If you prefer **New → Blueprint**, Render creates the identical
service from it.

Then **Create Web Service**:

1. The first build takes about 10 minutes, because the image carries Zeek, TShark and
   Suricata.
2. On first start the server:
   - runs migrations;
   - creates the demo accounts;
   - loads the guided demo case;
   - analyses the case's capture with the real tools.
   This takes about a minute after the port opens. **Logs** shows
   `Created INV-… with evidence …`, then the analysis.
3. If the URL is not `https://network-forensics.onrender.com`, note it. You need it in
   step 3.
4. **Settings → Deploy Hook**: copy the URL for step 4.

### 3. GitHub Pages

1. **Settings → Pages → Source: GitHub Actions**.
2. If the Render URL is not `https://network-forensics.onrender.com`, add a repository
   variable `API_ORIGIN` set to that URL (**Settings → Secrets and variables → Actions →
   Variables**). Then also update `CORS_ALLOWED_ORIGINS` in Render if the Pages origin is not
   `https://dennis027.github.io`.
3. Push to `main` (or run the **frontend → GitHub Pages** workflow by hand).

### 4. Continuous deployment

`.github/workflows/ci.yml` deploys the API only after every check passes. In order:

1. Backend tests and lint.
2. **hosted-image**: builds the Render image and runs it with Render's settings and 512 MB of
   memory against a throwaway PostgreSQL. Then `deploy/smoke_test.py` checks:
   - token sign-in and CORS;
   - analysis of the demo capture by real Zeek and Suricata;
   - all 11 detection rules firing on its ground truth;
   - logout revoking the token.
3. **deploy-api** (pushes to `main` only): migrates Neon, then calls the Render Deploy Hook.

Create a GitHub environment named `production` with two secrets:

| Secret | Value |
|---|---|
| `NEON_DATABASE_URL` | the same string as Render's `DATABASE_URL` |
| `RENDER_DEPLOY_HOOK_URL` | from Render → Settings → Deploy Hook |

Auto-Deploy is off on the Web Service, so an untested commit never reaches Render.
Frontend-only commits don't rebuild the API (the "Did the API change?" step).

### 5. Check it

```bash
python3 deploy/smoke_test.py https://network-forensics.onrender.com
```

The smoke test runs against the live service as well as in CI. It only reads, plus one
sign-in and one sign-out.

## Accounts on the public demo

| Account | Password | Use |
|---|---|---|
| `analyst` | `explore-the-capture` (shown on the sign-in page) | Work the guided case: triage, notes, hunts, packet views, report drafts |
| `viewer` | same | Read-only |
| `lead`, `admin` | `DEMO_ADMIN_PASSWORD` (Render → Environment) | Finalise reports, manage users and rules |

Every start resets these passwords to the configured values. If you change the public
password, change it in **both** the Web Service's `DEMO_PASSWORD` (and `render.yaml`) and
`frontend/.env.ghpages` (`VITE_DEMO_PASSWORD`).

## Limits of the free plans

- **Sleep.** Render stops a free service after 15 minutes without traffic, and the next
  request wakes it in about a minute. The sign-in page says so. Jobs that were running when
  it stopped are marked failed ("Interrupted: the server restarted…") at the next start.
  Start them again from the UI.
- **Temporary disk.** Uploaded captures, Zeek logs and extracted files are lost on restart.
  Their telemetry, detections, notes and reports stay in Neon. The demo capture comes back
  from the image. Downloading an extracted file after a restart explains that the content is
  gone, and re-running analysis carves it again.
- **Memory (512 MB).** `EVIDENCE_MAX_BYTES` is set to 50 MB, and analysis runs one capture
  at a time. CI runs the demo capture (14 MB, 12,814 packets) under the same limit.
- **Neon storage (0.5 GB).** Telemetry is about 1 KB per connection row. Delete old demo
  uploads if storage fills.

## Security trade-offs

The Compose stack isolates parsing of untrusted captures in a separate container. The hosted
demo cannot, because Render's free plan offers one container with outbound network access.
Concretely:

- Zeek, TShark and Suricata run as subprocesses of the API process, as an unprivileged user.
  Each gets a stripped environment (no secrets in its variables), a wall-clock timeout
  (`ANALYSIS_TOOL_TIMEOUT`) and an address-space limit. They do not get a read-only
  filesystem, a network namespace without egress, a separate user, or a separate database
  role. Because they run as the same user as the API, a parser exploit could still read the
  API's secrets (for example through `/proc`) and reach the database.
- Anyone with the public password can upload a capture. The 50 MB cap and the login and job
  throttles limit abuse but do not prevent it.

**Use the hosted demo for synthetic or lab captures only. Never upload real evidence to it.**
For real cases, run the Compose stack, where the sandbox and the controls in
docs/SECURITY_REVIEW.md apply. The review's
[§6 Hosted demo mode](SECURITY_REVIEW.md#6-hosted-demo-mode-render--neon--github-pages)
rates these risks (H1–H4).

Other hosted-mode controls:

- **Sign-in tokens.** Random 256-bit values with an `ths_` prefix, stored as SHA-256 only.
  They expire after 8 hours (`SIGNIN_TOKEN_TTL_SECONDS`) and are deleted on logout,
  deactivation and password reset. Each sign-in gets its own token, so visitors sharing the
  demo account do not sign each other out.
- **Token storage in the browser.** Kept in `sessionStorage`, so it is gone when the tab
  closes. The Pages build carries a Content Security Policy `<meta>` tag allowing scripts
  only from the site itself and API calls only to the Render origin.
- **CORS.** Only the listed origins. No credentials (cookies) are ever allowed cross-site.
- **The Django admin is off.** It is a second, cookie-based sign-in.
- **Client IP.** No nginx sets `X-Real-IP` here, so `TRUSTED_PROXY_COUNT=1` makes the audit
  log and throttles use the address Render's proxy appended to `X-Forwarded-For`. A client
  cannot spoof that address. After the first deploy, sign in once and check that the audit
  log shows your public IP. If it shows a Render-internal address, raise the count to 2.

## Running the hosted image locally

```bash
docker build -f backend/Dockerfile.render -t tracehound/render .
docker network create th-hosted
docker run -d --name th-pg --network th-hosted -e POSTGRES_PASSWORD=pw postgres:16-alpine
docker run --rm --name th-api --network th-hosted -p 10000:10000 --memory 512m \
  -e DATABASE_URL=postgres://postgres:pw@th-pg:5432/postgres -e DJANGO_SECRET_KEY=local \
  -e DJANGO_ALLOWED_HOSTS=localhost -e DJANGO_SECURE_COOKIES=false \
  -e TRACEHOUND_AUTH_MODE=token -e CORS_ALLOWED_ORIGINS=https://dennis027.github.io \
  -e DEMO_MODE=true -e DEMO_PASSWORD=explore-the-capture -e DEMO_ADMIN_PASSWORD=local-admin-pass \
  tracehound/render
python3 deploy/smoke_test.py http://localhost:10000
```

To point a local frontend at it, add `VITE_API_BASE=http://localhost:10000`,
`VITE_AUTH_MODE=token`, and `http://localhost:5173` in `CORS_ALLOWED_ORIGINS`.
