# Tracehound

Network forensics, incident investigation and threat-hunting platform. Analysts load packet
captures into investigations. The platform turns them into searchable, correlated
network telemetry and explainable detections, and keeps the custody and audit trail a
forensic report needs.

> **Status: all 8 phases built.** 172 backend tests, 10 real-tool tests (Zeek, Suricata and
> TShark against a lab capture with known ground truth) and 7 frontend tests pass. Design:
> [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Operations: [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
> Security: [docs/SECURITY_REVIEW.md](docs/SECURITY_REVIEW.md).

The platform keeps three things apart: **observed facts** (telemetry, hashes, custody),
**hypotheses** (detections, each with the numbers behind it) and **conclusions** (an
analyst's triage verdict with written reasoning). Reports keep that distinction.

## What works

| Area | Capability |
|---|---|
| Auth and RBAC | Session login with CSRF and login throttling. Roles `admin` / `lead` / `analyst` / `viewer`, plus per-case membership. Bearer API tokens (hashed at rest). |
| Investigations | Case numbers, priority, lead and members, a 6-state workflow with required reasons, notes, notifications |
| Evidence | Streaming upload with MD5/SHA-1/SHA-256, magic-byte validation, read-only storage, chain of custody, re-verification, an optional live-capture sensor |
| Analysis | Zeek 9 + Suricata 7 + TShark 4.4 in a no-egress, read-only, capability-free sandbox. COPY-loaded telemetry, with each Suricata alert linked to its Zeek connection. |
| Detections | 9 behavioural rules: port scan, beaconing (jitter), DNS tunnelling, DGA, exfiltration, long connections, brute force with a possible-success check, suspicious TLS, executable download. Plus Suricata signatures and IOC matches. Every detection carries an explanation built from the measured numbers, ATT&CK techniques, recommendations and supporting Zeek uids. Admins tune thresholds per rule. |
| Triage | Open / investigating / true positive / benign / false positive; closing requires a written verdict. Case or global allowlist entries with a reason and an optional expiry. |
| Intel | IOC library (IP, CIDR, domain, URL, hashes), case or global scope, bulk import (defanged input accepted), retro-hunt over past captures, sightings, CSV export, optional AbuseIPDB enrichment |
| Workspace | Explorers for connections, DNS, HTTP, TLS, files, notices and Suricata alerts. Packet list, follow stream (text/hex) and frame dissection, read from the original capture. Host graph. Two-lane timeline with a traffic histogram. Stack-counting hunts, with a built-in library and saved/shared hunts. |
| Reports | Draft editor with a live preview. Finalising freezes a SHA-256-sealed snapshot. PDF, JSON and CSV export, with the digest in the PDF footer and the `X-Report-SHA256` header. |
| Demo | `make demo` seeds a guided investigation from a synthetic lab capture, with a 10-step checklist |
| Audit and ops | Append-only, hash-chained audit log with signed off-host anchors. Prometheus metrics, backup and restore scripts, a load-test write-up. |

## Hosted demo

The frontend runs on GitHub Pages and the API on Render (free plan), with the database on Neon:
**https://dennis027.github.io/network-forensics/**. Sign in as `analyst` / `explore-the-capture`
and open the "Lab: compromised workstation…" case. The API sleeps when idle, so the first
sign-in can take a minute.

The hosted API is one container. It holds the API, background task threads and the real
Zeek, TShark and Suricata, with token sign-in instead of cookies. It does not have the
Compose stack's isolated analysis sandbox, so use it with lab captures only. CI builds the
hosted image and runs it under the free plan's 512 MB memory limit. A smoke test then checks
the full case end to end, and only after it passes does CI migrate Neon and deploy. Setup,
limits and security trade-offs: [docs/deploy-render.md](docs/deploy-render.md).

## Quick start

Requirements: Docker with Compose v2.

```bash
cp .env.example .env          # then replace every CHANGE_ME value
make up                       # build and start → http://localhost:8088
make seed                     # demo accounts: admin, lead, analyst, viewer (password = DEMO_PASSWORD)
make demo                     # optional: lab capture + guided investigation (DEMO_MODE=true only)
```

Sign in as `lead` and open the "Lab: compromised workstation, C2 and data theft"
investigation. The **Guided demo** panel walks you through triage, packets, graph, hunting,
IOCs, the timeline and a finalised PDF report.

Generate secrets with `python3 -c "import secrets; print(secrets.token_urlsafe(50))"`.

| Command | Does |
|---|---|
| `make dev` | Hot-reload stack (Django `runserver` + Vite) |
| `make test` | Backend tests against real PostgreSQL and Redis |
| `make test-analysis` | Real Zeek/Suricata/TShark tests in the sandbox image, checked against lab ground truth |
| `make rules-update` | Download Suricata ET Open into the read-only rules volume |
| `make lint` | Ruff |
| `make verify-audit` | Recompute the audit hash chain |

Frontend checks run inside the image build (`vue-tsc`, `vitest`, `vite build`), so a type
error fails `make up`.

## Layout

```
backend/                Django 5.2 + DRF
  apps/core/            health, pagination, error envelope, throttles
  apps/accounts/        custom User, roles, session auth, user admin
  apps/audit/           hash-chained append-only audit log
  apps/investigations/  cases, workflow rules (workflow.py), notes
  apps/evidence/        upload, hashing, storage, custody
  apps/analysis/        sandbox pipeline: Zeek, Suricata, TShark adapters, loaders, lab generator
  apps/telemetry/       normalised network tables, explorers, graph, hunting, packet views
  apps/detections/      rule engine, rules/, triage, suppressions, ATT&CK map
  apps/intel/           indicators, matching, retro-hunt, enrichment
  apps/reports/         timeline, snapshot builder, PDF/JSON/CSV renderers
  apps/tokens/ apps/notifications/ apps/sensor/ apps/ops/
frontend/               Vue 3 + TypeScript + Vite + Tailwind, served by nginx-unprivileged
docs/                   ARCHITECTURE, DEPLOYMENT, PERFORMANCE, SECURITY_REVIEW
docker-compose.yml      production-like stack; compose.dev.yml adds hot reload and test runners
```

Business rules live in `services.py` (and `workflow.py`, `engine.py`). Views only authorise
and validate.

## API sketch

```
POST /api/auth/login/                    GET  /api/auth/me/
GET  /api/investigations/?status=&priority=&search=&ordering=
POST /api/investigations/                PATCH /api/investigations/{id}/
POST /api/investigations/{id}/transition/   {"to_status": "...", "reason": "..."}
GET|POST /api/investigations/{id}/members/  DELETE /api/investigations/{id}/members/{user_id}/
GET  /api/investigations/{id}/transitions/  GET /api/investigations/{id}/activity/
GET  /api/dashboard/summary/
GET  /api/audit/events/   GET /api/audit/verify/        (admin)
GET|POST|PATCH /api/users/                                (admin)

GET|POST /api/investigations/{id}/evidence/   POST /api/evidence/{id}/{verify,analyse}/   GET /api/evidence/{id}/{custody,download}/
GET  /api/telemetry/{connections,dns,http,tls,files,notices,alerts}/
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
```

Errors always use the shape `{"error": {"code", "message", "details"}}`.

## Known limitations

- Serve it over HTTPS: terminate TLS in front of `web` and keep `DJANGO_SECURE_COOKIES=true`
  (DEPLOYMENT §3).
- The analysis sandbox still uses the main database role. A dedicated least-privilege role is
  the top recommendation in the security review (R1).
- Enrichment needs an operator-provided egress proxy. Without one it reports that it is
  unavailable (DEPLOYMENT §10).
- Detections are built for captures of up to a few GB per evidence item. See
  docs/PERFORMANCE.md for measured limits.
- Behind Docker's port proxy, the audit log records the Docker gateway as the client IP.
  Behind a real reverse proxy it records the proxy-supplied `X-Real-IP`.
