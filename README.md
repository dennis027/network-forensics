# Tracehound

A self-hosted platform for **network forensics, incident investigation and threat
hunting**. Load packet captures into an investigation. Tracehound runs them through
**Zeek, Suricata and TShark** in a sandbox and turns them into searchable, correlated
telemetry. Explainable behavioural detections, IOC matching and stack-counting hunts run
over that telemetry. The case ends in a SHA-256-sealed report. Every step is recorded in a
chain of custody and a hash-chained audit log.

![Detections queue for the guided demo case, dark theme](docs/screenshots/detections-dark.png)

### Try it online

**[dennis027.github.io/network-forensics](https://dennis027.github.io/network-forensics/)**: click
**Use the demo account** on the sign-in page.

| Username | Password | Can do |
|---|---|---|
| `analyst` | `explore-the-capture` | Work the guided case: triage detections, read packets, hunt, write notes and report drafts |
| `viewer` | `explore-the-capture` | Read only |

The case is **synthetic**. It is a 14 MB lab capture of a 2.5-hour SPAN session with planted
C2 beaconing, DNS tunnelling, a DGA, a port scan, an SSH brute force, an executable
download and 12 MiB of data theft. On the hosted demo it is analysed by the real Zeek and
Suricata, the same as in the Docker stack.

It runs on free hosting. The API sleeps after 15 minutes without traffic, and the first
sign-in after that takes about a minute while it wakes. Everyone shares the demo accounts,
so upload lab captures only, never real evidence. Hosting details, limits and security
trade-offs are in [docs/deploy-render.md](docs/deploy-render.md).

> **Ground rules this project follows**
> * **Evidence is immutable.** Captures are hashed (MD5, SHA-1, SHA-256) while they upload,
>   stored read-only, and re-verified before every analysis. Analysis refuses to run on a
>   hash mismatch.
> * **Untrusted input is parsed in a sandbox.** Zeek, TShark and Suricata run in a
>   container with no network egress, a read-only root filesystem, no capabilities and a
>   read-only evidence mount.
> * **Fact, hypothesis and conclusion stay apart.** Telemetry is observed fact. A detection
>   is a hypothesis, with the numbers that triggered it. Only an analyst's verdict, with
>   written reasoning, is a conclusion. Reports keep the three separate.
> * **No fake features.** A module either works end to end (backend, UI, tests, docs) or it
>   is not in the navigation.

---

## Contents

- [Features](#features)
- [Screenshots](#screenshots)
- [Walkthrough: the guided demo case](#walkthrough-the-guided-demo-case)
- [Quick start (Docker Compose)](#quick-start-docker-compose)
- [Hosted deployment (GitHub Pages + Render + Neon)](#hosted-deployment-github-pages--render--neon)
- [Architecture](#architecture)
- [Configuration](#configuration)
- [Roles and permissions](#roles-and-permissions)
- [Project layout](#project-layout)
- [API](#api)
- [Development and tests](#development-and-tests)
- [Troubleshooting](#troubleshooting)
- [Known limitations](#known-limitations)
- [Documentation](#documentation)
- [Legal and ethical use](#legal-and-ethical-use)

---

## Features

| Area | What you get |
|---|---|
| **Investigations** | Case numbers, priority, lead and members, and a 6-state workflow (open, investigating, escalated, contained, resolved, closed). Escalating, closing and reopening a case require a written reason, which appears in the report. Pinned notes, activity feed, notifications. |
| **Evidence** | Streaming upload of pcap/pcapng with hashes computed during the upload, magic-byte validation and read-only storage. Chain of custody for every acquisition, verification, analysis, export and restore. Re-verification on demand. Optional live-capture sensor. |
| **Analysis** | Zeek 9 (conn, dns, http, ssl/x509, files, notice, weird), Suricata 7 (bundled rules plus optional ET Open) and TShark 4.4, in a sandboxed worker. Telemetry is bulk-loaded with PostgreSQL `COPY`. Every run records tool versions, `capinfos` output and the SHA-256 of each log. |
| **Traffic Explorer** | Connections, DNS, HTTP, TLS, carved files, Suricata alerts and Zeek notices. Filters by IP or CIDR, port, protocol and bytes. Any highlighted value is a pivot. |
| **Packets on demand** | Packet list, **Follow Stream** (text or hex) and per-frame dissection, read by TShark from the original capture. Every view is audited. |
| **Detections** | 9 behavioural rules: port scan, beaconing by jitter, DNS tunnelling, DGA, exfiltration, long connections, brute force with a check for possible success, suspicious TLS, and executable downloads. Plus Suricata signatures and IOC matches. Each detection explains itself with the measured numbers, ATT&CK techniques, suggested next steps and the supporting Zeek uids. Admins tune each rule's thresholds. |
| **Triage** | Open / investigating / true positive / benign / false positive. Closing a detection requires a written verdict. Allowlist entries for one case or globally, each with a reason and an optional expiry. |
| **IOC intelligence** | Indicators: IPs, CIDRs, domains, URLs and hashes, scoped to one case or global. Bulk import accepts defanged values. New indicators are **retro-hunted** across past captures. Sightings, CSV export, optional AbuseIPDB enrichment. |
| **Threat hunting** | Stack counting over any dataset and field, rarest values first, with a built-in hunt library and saved, shareable hunts. |
| **Network graph and timeline** | Two-column host graph: your network on the left, the internet on the right, hostnames from DNS/TLS/HTTP, conversations coloured by detection severity and labelled with the rule that fired, fan-outs folded into one card. Two-lane timeline: the network lane (capture windows, detections, notices) and the case lane (what the team did), over a traffic histogram. |
| **Reports** | Draft editor with a live preview that matches the export exactly. Finalising freezes a SHA-256-sealed snapshot. PDF, JSON and CSV export, with the digest in the PDF footer and the `X-Report-SHA256` header. |
| **Audit and operations** | Append-only, hash-chained audit log with signed off-host anchors. Bearer API tokens (hashed, optionally read-only). Prometheus metrics. Backup and restore scripts with a rehearsal mode. |
| **Guided demo** | `make demo` seeds a synthetic case with a briefing note, case IOCs and a 10-step checklist that ticks itself off as you work. |

---

## Screenshots

All of these come from the hosted demo, signed in as `analyst`, except the two report
screenshots, which were taken as `lead`.

| | |
|---|---|
| **Sign in**<br>The hosted build shows the public demo account and warns that the server may be waking up.<br>![Sign-in page](docs/screenshots/login.png) | **Investigation**<br>The guided-demo checklist, detection counts by severity, the team and the status history.<br>![Investigation page](docs/screenshots/investigation.png) |
| **Detection detail**<br>What the rule measured (beaconing: 45 connections, 60 s interval, jitter CV 0.014), ATT&CK techniques, supporting Zeek uids, next steps and the analyst verdict form.<br>![Detection drawer](docs/screenshots/detection-drawer.png) | **Follow Stream**<br>TShark reassembles the C2 check-in from the original capture: `POST /gate.php` and the server's reply.<br>![Follow stream](docs/screenshots/follow-stream.png) |
| **Traffic Explorer**<br>Summary tiles, then one tab per Zeek log, with pivots on every IP, port, service and uid.<br>![Traffic Explorer](docs/screenshots/traffic.png) | **Evidence item**<br>Hashes, the analysis run with its pipeline version, and the full chain of custody, including a hash-checked restore.<br>![Evidence detail](docs/screenshots/evidence-detail.png) |
| **Threat hunting**<br>The "DNS TXT queries by parent domain" hunt finds 250 unique tunnel subdomains.<br>![Threat hunting](docs/screenshots/hunting.png) | **Network graph**<br>Inside hosts on the left, outside on the right, worst first. Coloured lines are conversations a rule fired on; the scanner's 62 targets fold into one card.<br>![Network graph](docs/screenshots/graph.png) |
| **Timeline**<br>Traffic histogram with detections as red dots, then capture, detections and Zeek notices in order.<br>![Timeline](docs/screenshots/timeline.png) | **IOC intelligence**<br>Case-scoped indicators with sightings found by retro-hunt.<br>![IOC intelligence](docs/screenshots/intel.png) |
| **Detection rules**<br>What each rule decides, its ATT&CK mapping, its tunable parameters and their defaults, and what it cannot see.<br>![Detection rules](docs/screenshots/rules.png) | **Report editor**<br>Executive summary and conclusions on the left, and on the right the exact preview that the PDF, JSON and CSV contain.<br>![Report editor](docs/screenshots/report-editor.png) |
| **Report PDF**<br>Page 1 of the export. Open hypotheses are kept apart from confirmed findings, and the snapshot SHA-256 is in the header and footer.<br>![Report PDF](docs/screenshots/report-pdf.png) | |

---

## Walkthrough: the guided demo case

The demo case is **INV-2026-00001, "Lab: compromised workstation, C2 and data theft"**. The
pinned briefing sets the scene: an EDR alert on `10.20.0.23`, and a SPAN capture from the
core switch. The checklist on the case page follows these steps.

1. **Check the evidence.** In **Evidence**, open `core-sw-01-span-20261120.pcap`. Its hash
   was verified before analysis. The analysis run shows the pipeline version and duration,
   and the chain of custody lists every action.
2. **Triage detections.** In **Detections**, start with critical and high. Each one says
   what the rule measured. Beaconing, for example: 45 connections at a 60 s interval with
   jitter CV 0.014 over 44 minutes.
3. **Go down to the bytes.** In a detection, **Show supporting events** opens the
   matching connections in the Traffic Explorer. **Packets of first event** opens the
   reassembled stream. For the beacon, that is an HTTP `POST /gate.php` with an encoded body.
4. **See who talked to whom.** Open **Network Graph**. It opens on *Suspicious activity*: click 10.20.0.23 under *What stands out* to trace its conversations to the C2 host.
5. **Hunt for what the rules missed.** In **Threat Hunting**, run *Rare HTTP user agents*
   or *DNS TXT queries by parent domain* from the library.
6. **Match indicators.** Two case IOCs (the C2 domain and the staging IP) are already
   loaded. Add your own, and the retro-hunt will find sightings in past captures.
7. **Give verdicts.** Mark each detection true positive, benign or false positive, and
   write your reasoning. Suppress the benign ones.
8. **Build the story.** **Timeline** puts the attack chain next to what the team did.
9. **Report.** Write the executive summary and conclusions. A lead finalises the report,
   which seals the snapshot, and then exports the PDF.

What the capture contains (its ground truth, which `make test-analysis` and the hosted
smoke test check):

| Activity | Hosts | Expected detection |
|---|---|---|
| HTTP C2 beacon every 60 s to `cdn-update-check.example.net` (`/gate.php`) | 10.20.0.23 → 203.0.113.50 | `beaconing`, `ioc_match`, Suricata |
| Self-signed, expired TLS certificate on the C2 host | → 203.0.113.50 | `suspicious_tls` |
| 250 TXT queries to `*.exfil-tunnel.example` | 10.20.0.31 | `dns_tunnel`, Suricata |
| 80 NXDOMAIN answers for random-looking domains | 10.20.0.44 | `dga` |
| 300-port scan, ≥ 290 rejected | 10.20.0.66 | `port_scan` |
| SSH brute force | 10.20.0.99 → 10.20.0.10 | `brute_force`, Suricata |
| Windows executable over HTTP | 198.51.100.23 → 10.20.0.15 | `executable_download`, Suricata |
| 12 MiB upload to a staging server | 10.20.0.52 → 198.51.100.77 | `data_exfiltration`, `ioc_match`, Suricata |
| SSH session longer than 2 hours | 10.20.0.23 → 192.0.2.10 | `long_connection` |

Altogether that is 19 detections across all 11 rules, from 12,814 packets.

---

## Quick start (Docker Compose)

Requirements: Docker with Compose v2. For evaluation, 4 GB of RAM and about 3 GB of disk
for images are enough. Production sizing is in DEPLOYMENT §1.

```bash
git clone https://github.com/dennis027/network-forensics.git && cd network-forensics
cp .env.example .env          # replace every CHANGE_ME value
make up                       # build and start: http://localhost:8088
make seed                     # demo accounts admin, lead, analyst, viewer (password = DEMO_PASSWORD)
make demo                     # lab capture + guided investigation (needs DEMO_MODE=true)
```

Generate secrets with `python3 -c "import secrets; print(secrets.token_urlsafe(50))"`.

Sign in as `lead` and open the *Lab: compromised workstation, C2 and data theft* case.
Analysis takes about 15 seconds. Detections appear as soon as it finishes.

| Command | Does |
|---|---|
| `make up` / `make down` | Start or stop the production-like stack |
| `make dev` | Hot-reload stack (Django `runserver` + Vite) |
| `make logs` | Follow the logs |
| `make test` | Backend tests against real PostgreSQL and Redis |
| `make test-analysis` | Real Zeek, Suricata and TShark in the sandbox image, checked against the lab ground truth |
| `make lint` | Ruff |
| `make lab-pcap` | Write the synthetic lab capture to `./lab/lab.pcap` |
| `make rules-update` | Download Suricata ET Open into the read-only rules volume |
| `make verify-audit` | Recompute the audit hash chain |

Frontend checks (`vue-tsc`, `vitest`, `vite build`) run inside the image build, so a type
error fails `make up`.

For a server deployment (TLS in front of `web`, backups, audit anchoring, monitoring, API
tokens, the live-capture sensor and the hardening checklist), see
[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).

---

## Hosted deployment (GitHub Pages + Render + Neon)

The public demo runs the same code with three switches turned on:

| | Docker Compose | Hosted |
|---|---|---|
| Frontend | nginx in the `web` container | GitHub Pages (`npm run build:ghpages`) |
| Sign-in | Session cookie + CSRF | Bearer sign-in token (`TRACEHOUND_AUTH_MODE=token`). Cross-site cookies are blocked by Safari, Brave and Firefox. |
| Tasks | Celery workers + Redis | Background threads in the API process (`TRACEHOUND_INPROCESS_TASKS=true`) |
| Analysis | Separate sandbox container | The same tools in the Render container (one Docker web service, `backend/Dockerfile.render`) |
| Database | PostgreSQL container | Neon |

CI (`.github/workflows/ci.yml`) builds the hosted image and runs it under the free plan's
512 MB memory limit. [`deploy/smoke_test.py`](deploy/smoke_test.py) then checks the whole
flow end to end: token sign-in, CORS, real Zeek and Suricata analysis of the demo capture,
all 11 rules firing, and logout revoking the token. Only after that does CI migrate Neon and
call Render's Deploy Hook. Frontend changes deploy to Pages through
`.github/workflows/pages.yml`.

The step-by-step setup (every Render field and environment variable, the Neon connection
string, the GitHub secrets), the free-plan limits and the security trade-offs are in
**[docs/deploy-render.md](docs/deploy-render.md)**.

---

## Architecture

```mermaid
flowchart LR
  B[Browser<br/>Vue 3 SPA] -->|HTTPS /api| W[web<br/>nginx-unprivileged]
  W --> API[backend<br/>Django + DRF, gunicorn]
  API --> PG[(PostgreSQL 16<br/>telemetry, cases, audit)]
  API --> R[(Redis<br/>broker + cache)]
  R --> WK[worker<br/>enrichment, retro-hunts, reports]
  R --> AW[analysis-worker<br/>Zeek · Suricata · TShark]
  AW -->|COPY| PG
  EV[[evidence volume<br/>read-only to the sandbox]] --> AW
  API -->|writes once| EV
  AW --> AR[[artifacts volume<br/>Zeek logs, carved files 0400]]
  subgraph sandbox [no egress · read-only rootfs · cap_drop ALL]
    AW
  end
```

1. **Upload.** The capture streams to quarantine and is hashed during the upload. Its
   magic bytes are checked, then it moves atomically into the read-only evidence store, and
   `Evidence` and `CustodyEvent` rows are written.
2. **Analyse.** The sandbox re-verifies the hash, runs `capinfos`, Zeek and Suricata, and
   bulk-loads normalised telemetry (`Connection`, `DnsEvent`, `HttpEvent`, `TlsEvent`,
   `ExtractedFile`, `SensorAlert`, `ZeekNotice`). It replaces the evidence's previous
   telemetry in one transaction. Every row keeps the Zeek `uid`.
3. **Detect.** Rules run SQL aggregations over that telemetry. A detection's fingerprint
   is `sha256(rule_id + key)`, so a re-run updates detections in place and never loses a
   verdict.
4. **Investigate.** Explorers query PostgreSQL: IPs are `inet` with CIDR lookups, text
   search uses trigram indexes, and timestamps have BRIN indexes. Packet views ask TShark
   to read the original capture.
5. **Report.** Finalising freezes a snapshot and its SHA-256. The PDF, JSON and CSV
   exports are all rendered from that snapshot.

The design decisions, including where and why this deliberately departs from the original
brief, are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Stack:** Python 3.12/3.13, Django 5.2, Django REST Framework, Celery, PostgreSQL 16,
Redis 7, Zeek 9, Suricata 7, TShark 4.4, Vue 3 + TypeScript + Vite + Tailwind, ReportLab,
Docker Compose.

---

## Configuration

Every setting comes from the environment. [`.env.example`](.env.example) lists them all
with comments. The ones you are most likely to change:

| Variable | Default | Purpose |
|---|---|---|
| `DJANGO_SECRET_KEY` | — | Required. Long random string. |
| `DJANGO_ALLOWED_HOSTS` / `DJANGO_CSRF_TRUSTED_ORIGINS` | localhost | Your hostname(s) and origin(s). |
| `DJANGO_SECURE_COOKIES` | `true` | Set `false` only for plain-HTTP localhost. |
| `DATABASE_URL`, `REDIS_URL` | compose services | Connection strings. |
| `EVIDENCE_MAX_BYTES` | 2 GiB | Largest capture accepted. |
| `ANALYSIS_AUTO_START` | `true` | Analyse each capture as soon as it is uploaded. |
| `DETECTION_HOME_NETS` | RFC 1918 + ULA | What counts as "inside" for rules and Suricata's `HOME_NET`. |
| `ABUSEIPDB_API_KEY`, `ENRICHMENT_PROXY` | empty | Optional enrichment, only through an allowlisting egress proxy. |
| `DEMO_MODE`, `DEMO_PASSWORD` | off | Seed the demo accounts and case. |
| `METRICS_TOKEN`, `AUDIT_ANCHOR_KEY` | empty | Prometheus scraping; HMAC key for audit-chain anchors. |

Settings used only by the hosted deployment (`TRACEHOUND_AUTH_MODE`,
`TRACEHOUND_INPROCESS_TASKS`, `CORS_ALLOWED_ORIGINS`, `TRUSTED_PROXY_COUNT`,
`DEMO_ADMIN_PASSWORD`, `SIGNIN_TOKEN_TTL_SECONDS`) are described in
[docs/deploy-render.md](docs/deploy-render.md).

---

## Roles and permissions

| Role | Can |
|---|---|
| `admin` | Everything, on every case, plus user management, rule tuning, global allowlists and the audit log |
| `lead` | Everything an analyst can do, plus finalising reports and reopening closed cases. The lead of a case also manages its members. |
| `analyst` | Create cases, upload evidence, change case status, triage, hunt, add IOCs, draft reports |
| `viewer` | Read only |

A case is visible only to its creator, its lead, its members and admins. Within a case,
the role decides what each person can do.

---

## Project layout

```
backend/                 Django 5.2 + DRF
  apps/core/             health, pagination, error envelope, throttles, hosted_boot
  apps/accounts/         users, roles, session and sign-in-token auth, user admin
  apps/audit/            hash-chained append-only audit log, anchors
  apps/investigations/   cases, workflow rules (workflow.py), notes, members
  apps/evidence/         streaming upload, hashing, read-only storage, chain of custody
  apps/analysis/         sandbox pipeline: Zeek/Suricata/TShark adapters, COPY loaders, lab generator
  apps/telemetry/        normalised network tables, explorers, graph, hunting, packet views
  apps/detections/       rule engine, rules/, triage, suppressions, ATT&CK map
  apps/intel/            indicators, matching, retro-hunt, enrichment
  apps/reports/          timeline, snapshot builder, PDF/JSON/CSV renderers
  apps/tokens/ apps/notifications/ apps/sensor/ apps/ops/
  config/                settings, URLs, Celery, in-process task runner (hosted)
  Dockerfile             API image          Dockerfile.analysis   sandbox image
  Dockerfile.render      single-container hosted image
frontend/                Vue 3 + TypeScript + Vite + Tailwind (nginx-unprivileged in Compose)
deploy/                  Render start script, gunicorn config, hosted smoke test
demo/lab.pcap            synthetic lab capture shipped with the hosted image (+ .sha256)
sensor/                  optional live-capture sensor (tcpdump ring buffer)
scripts/                 backup.sh, restore.sh
docs/                    architecture, deployment, hosted demo, performance, security review, screenshots
docker-compose.yml       production-like stack; compose.dev.yml adds hot reload and test runners
render.yaml              optional Render Blueprint (same settings as docs/deploy-render.md)
```

Business rules live in `services.py` (plus `workflow.py` and `engine.py`). Views only
authorise and validate.

---

## API

All endpoints are under `/api/`. Signed-in users can read the OpenAPI schema at
`/api/schema/` and browse it at `/api/docs/`. Authenticate with the session cookie (Compose), a sign-in token (hosted),
or a personal API token: `Authorization: Bearer th_…`, created under **API tokens**.

```
POST /api/auth/login/                    GET  /api/auth/me/              POST /api/auth/logout/
GET  /api/investigations/?status=&priority=&search=&ordering=
POST /api/investigations/                PATCH /api/investigations/{id}/
POST /api/investigations/{id}/transition/   {"to_status": "...", "reason": "..."}
GET|POST /api/investigations/{id}/members/  GET /api/investigations/{id}/activity/
GET  /api/dashboard/summary/
GET  /api/audit/events/   GET /api/audit/verify/        (admin)
GET|POST|PATCH /api/users/                                (admin)

GET|POST /api/investigations/{id}/evidence/   POST /api/evidence/{id}/{verify,analyse}/   GET /api/evidence/{id}/{custody,download}/
GET  /api/telemetry/{connections,dns,http,tls,files,notices,alerts}/   GET /api/telemetry/summary/?evidence=
POST /api/telemetry/packet-views/  {evidence, uid, kind: packets|stream|frame, frame?}   → 200 cached | 202 poll GET .../{id}/
GET  /api/telemetry/stack/?dataset=&field=&order=rare|common    GET /api/telemetry/graph/   GET /api/telemetry/histogram/
GET|POST /api/telemetry/hunts/            GET /api/telemetry/hunt-library/
GET  /api/detections/?investigation=&severity=&status=&rule_id=&ip=   PATCH /api/detections/{id}/  {status, verdict_note}
GET  /api/detections/summary/            POST /api/investigations/{id}/detections/run/
GET  /api/detection-rules/   PATCH /api/detection-rules/{id}/ (admin)    GET|POST|DELETE /api/suppressions/
GET|POST|PATCH /api/intel/indicators/    POST /api/intel/indicators/import/   GET /api/intel/indicators/{id}/sightings/
GET  /api/intel/indicators/export/       POST /api/intel/enrich/
GET|POST|PATCH /api/reports/             POST /api/reports/{id}/finalize/
GET  /api/reports/{id}/preview/          GET  /api/reports/{id}/export/?type=pdf|json|csv
GET  /api/investigations/{id}/timeline/?lane=network|case
GET  /api/health/                        GET  /api/metrics  (Bearer METRICS_TOKEN)
```

Errors always use the shape `{"error": {"code", "message", "details"}}`.

---

## Development and tests

```bash
make dev             # Django runserver + Vite with hot reload
make test            # backend: 190 tests on real PostgreSQL + Redis
make test-analysis   # 10 tests that run the real Zeek, Suricata and TShark against the lab ground truth
make lint            # ruff
cd frontend && npm test            # vitest
cd frontend && npm run build:ghpages   # the GitHub Pages build
```

What the suites cover:

- **Backend (pytest).** Permissions and case scoping, the investigation workflow, the
  evidence upload and hashing path, custody and audit-chain integrity, pipeline
  idempotency and failure handling, loader coercion of hostile log values, every detection
  rule, triage and suppression, IOC matching and retro-hunts, report sealing and export,
  API tokens, and the hosted mode (sign-in tokens, in-process tasks, restart recovery and
  the hash-checked restore).
- **Real tools (`-m tools`).** The lab generator writes a capture with known ground truth.
  The real Zeek, Suricata and TShark analyse it, and the tests assert exact counts and that
  every rule fires.
- **Hosted image (CI).** `deploy/smoke_test.py` runs against the single-container image
  under a 512 MB limit.

---

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| Hosted demo: "The server is waking up" at sign-in | Render's free plan sleeps after 15 minutes. Wait about a minute and sign in again. |
| Hosted demo: an upload disappeared | The free plan's disk is temporary, so uploads are lost on restart. Their telemetry and detections stay in Neon. The demo capture is restored automatically. |
| A job shows "Interrupted: the server restarted…" | The process stopped while the job ran (a hosted restart, or a Compose worker crash). Start it again from the evidence item. |
| Analysis fails with "Evidence integrity check failed" | The stored file no longer matches the hash taken at upload. That is the system working as intended: treat it as an incident and check the custody log. |
| `make up` fails in the frontend build | A type error or a failing vitest test. Run `cd frontend && npm run build` to see it. |
| Sign-in works but every request returns 403 (Compose) | The CSRF cookie or origin doesn't match. Set `DJANGO_CSRF_TRUSTED_ORIGINS` to the exact URL you browse to, and `DJANGO_SECURE_COOKIES=false` only on plain-HTTP localhost. |
| Extracted-file download says the content is gone | The artifacts volume (or the hosted temporary disk) was reset. Re-run analysis to carve the file again. |
| Packet view stays queued | No analysis worker is consuming the `analysis` queue. Check `docker compose ps analysis-worker`. |

---

## Known limitations

- **TLS is your job in Compose.** Terminate TLS in front of `web` and keep
  `DJANGO_SECURE_COOKIES=true` (DEPLOYMENT §3).
- **The sandbox still uses the main database role.** A dedicated least-privilege role is
  the top recommendation of the security review (R1).
- **The hosted demo has no parser sandbox.** The tools run in the API container: see
  [docs/SECURITY_REVIEW.md §6](docs/SECURITY_REVIEW.md#6-hosted-demo-mode-render--neon--github-pages).
  Use lab captures only there.
- **Enrichment needs an egress proxy.** Without an operator-provided proxy, enrichment
  reports that it is unavailable (DEPLOYMENT §10).
- **Capture size.** Detections are built for captures of up to a few GB per evidence item.
  The measured limits are in [docs/PERFORMANCE.md](docs/PERFORMANCE.md).
- **Client IP behind Docker's port proxy.** The audit log records the Docker gateway as
  the client IP. Behind a real reverse proxy it records the proxy-supplied `X-Real-IP`.

---

## Documentation

| Document | Covers |
|---|---|
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Design principles, changes to the brief, request flow, module boundaries, data-volume strategy, detection approach, phase plan |
| [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) | Self-hosting: host requirements, TLS, first start, backups and restore, audit anchoring, monitoring, API tokens, live capture, signatures and enrichment, upgrades, hardening |
| [docs/deploy-render.md](docs/deploy-render.md) | The hosted demo: GitHub Pages + Render Web Service + Neon, CI deploys, limits, security trade-offs |
| [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md) | Threat model, controls, findings and recommendations, including hosted mode |
| [docs/PERFORMANCE.md](docs/PERFORMANCE.md) | Load-test method and measured query and detection times |

---

## Legal and ethical use

Analyse only traffic you are authorised to capture and examine. Packet captures often
contain personal data and credentials: handle them under your organisation's evidence and
privacy procedures. The demo capture is synthetic. It is generated by
`backend/apps/analysis/lab/generator.py` and uses documentation address ranges and
`example` domains only.
