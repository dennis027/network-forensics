# Tracehound security review

Reviewed: 2026-12-04, the whole system at the end of Phase 8 (§6, hosted mode, added 2026-12-05) (all apps under
`backend/apps/`, the SPA, `docker-compose.yml`, the analysis sandbox image).
Method: threat model first, then a code read of every trust boundary below, checked against the
test suite (172 backend tests, 10 real-tool tests, 7 frontend tests). Findings fixed during the
review are listed in §4; accepted residual risks with recommendations are in §5.

## 1. What we protect, and from whom

| Asset | Why it matters |
|---|---|
| Evidence (captures) and derived telemetry | Confidential (payloads, credentials on the wire) and must stay forensically sound |
| Case conclusions, reports, audit trail | Must be attributable and tamper-evident: a court or auditor may rely on them |
| Platform accounts and sessions | An admin session sees every case |

| Adversary | Capability we assume |
|---|---|
| **Hostile capture** | Anyone whose traffic was captured controls packet bytes, so domain names, user agents, URIs, certificate fields, file contents and malformed frames aimed at parser bugs |
| Authenticated insider with too little need-to-know | A valid account with a low role, or a member of a different case |
| Network attacker in front of the web tier | Can reach the login page; cannot reach internal services |

The hostile-capture adversary drives most of the design: its data flows through Zeek, Suricata
and TShark, into the database, the SPA, PDFs and CSVs.

## 2. Trust boundaries and controls verified

### 2.1 Parsing hostile captures (analysis sandbox)
- Zeek, Suricata and TShark run only in `analysis-worker`: non-root, `cap_drop: ALL`,
  `no-new-privileges`, read-only root filesystem, `/tmp` tmpfs, 4 CPU / 4 GiB / 512 pids, and
  on the `internal: true` network with **no egress**. Evidence is mounted **read-only**.
- Every tool call is a fixed argv list, never a shell (`apps/analysis/tools.py:run`). The one
  value derived from a request, the TShark display filter for packet views, is built only from
  `ipaddress`-parsed IPs, `int` ports, `float` timestamps and an allowlisted protocol
  (`flow_filter`). Follow-stream accepts only `tcp`/`udp`. Endpoints come from the stored
  `Connection` row (an `inet` column), not from the request.
- The worker re-hashes evidence before analysis and refuses to run on a mismatch. Packet views
  are refused for evidence that is not `verified`.
- Suricata runs with a minimal offline config: EVE alerts only, no file-store, no Lua, no unix
  socket. Its rules come from the image or a read-only volume filled on the host
  (`make rules-update`), so the sandbox never needs internet access.
- **Fixed in this review:** the sandbox no longer receives secrets it does not use (§4.2).

### 2.2 Capture-derived strings in output
- **SPA:** Vue text interpolation only. There is no `v-html` or `innerHTML` anywhere in
  `frontend/src` (checked). nginx sends a strict CSP (`script-src 'self'`, `frame-ancestors
  'none'`). Raw payloads in the packet viewer are shown as text or hex, never rendered.
- **PDF (ReportLab):** `Paragraph` interprets a markup dialect, including `<img src>`, so every
  data value passes through `xml.sax.saxutils.escape` (`apps/reports/render.py:p`). Table cells
  are plain strings, which ReportLab does not parse. The only interpolated markup is a severity
  colour from a fixed server-side map. `reportlab>=4.2` is well past the CVE-2023-33733 fix.
- **CSV** (report export and IOC export): values that start with `= + - @ \t \r` are
  prefixed with `'`, which neutralises spreadsheet formula injection.
- **Downloads:** evidence and extracted files are `Content-Disposition: attachment` with
  `X-Content-Type-Options: nosniff`. The server never opens or executes extracted content.
  Report filenames are reduced to `[A-Za-z0-9._-]`.

### 2.3 Authorisation
- Every case-scoped queryset goes through `visible_to(user)`: investigations, evidence,
  telemetry, detections, suppressions, indicators, sightings, reports, packet views. Scope
  parameters (`?investigation=`, `?evidence=`) are resolved through the same managers
  (`telemetry.views._scope`, `detections.views._investigation`), so a foreign UUID gives 404,
  not data. Covered by cross-case tests in each app.
- Changes go through services that check `can_edit`: triage, suppressions, indicators,
  reports and re-runs. Viewers are read-only throughout.
- Role gates:
  - Closing a detection (true positive, benign or false positive) requires a written verdict.
  - Global allowlist entries and global IOCs need a lead or admin. A global entry must name
    an IP, a CIDR no wider than /8, or a domain. No "suppress everything" rule is possible.
  - Rule tuning is admin-only, and parameters are coerced and range-checked.
  - Only the case lead or an admin can finalise a report.
- Saved hunts: the server strips scope parameters (`investigation`, `evidence`), so a
  shared hunt cannot carry one case's scope into another. Only the owner or an admin can
  edit one.

### 2.4 Integrity and accountability
- Audit log: append-only (an ORM guard and a PostgreSQL trigger) and SHA-256 hash-chained.
  Signed chain-head anchors are shipped off-host (DEPLOYMENT §6). Every action added in
  Phases 4–6 writes an audit event:
  - triage, suppression create and revoke, rule changes;
  - indicator create, update and import, enrichment requests;
  - packet views;
  - report create, update, finalise and export, including the content digest.
- Final reports are immutable. The snapshot is frozen at finalisation and sealed with SHA-256
  over canonical JSON. Exports of a final report always come from that snapshot, so the PDF,
  the JSON, the `X-Report-SHA256` header and the audit event all carry the same digest.
- Detections are idempotent (fingerprint upsert). A rule re-run never overwrites a triage
  verdict, and deletes only stale detections that are still open and untriaged.

### 2.5 Outbound calls (enrichment)
- AbuseIPDB enrichment is off without a key, runs only on an analyst's click, and only sends
  addresses where `ipaddress.is_global` is true. Private, reserved and documentation ranges are
  refused before any network call. The endpoint is a fixed HTTPS URL; the user supplies only
  the IP, and it is URL-encoded. There is a daily budget, and results are cached.
- The workers have no egress. Enrichment works only through an operator-run allowlisting
  proxy (`ENRICHMENT_PROXY`), so a compromised worker cannot reach arbitrary hosts.

### 2.6 Web tier
- Session cookies are `HttpOnly`, `SameSite=Lax` and `Secure` (default on). CSRF is enforced,
  including on login, and login is throttled. Sessions last 8 hours. API tokens are stored as
  SHA-256 hashes and only their prefix is shown. Uploads use server-generated paths and
  magic-byte format detection, with streaming hashes and a size cap.

## 3. Things checked and found sound

The following were read and found correct: the detection rules' raw SQL is fully
parameterised, and the only interpolated fragments are the `inet` comparisons built from
settings. Stack counting accepts only allowlisted `(dataset, field)` pairs. IOC import stops at
10,000 lines, and each field is length-bounded. The DRF `?format=` collision on report export
was avoided by using `?type=`, so no content negotiation is triggered by user input.

## 4. Findings fixed in this review

### 4.1 Unthrottled job creation (medium: authenticated denial of service)
Any member of a case, including a viewer, could `POST /api/telemetry/packet-views/` in a loop
with different flows or frames. Each request queues a TShark pass over the whole original
capture (a 900 s timeout) on the shared `analysis` queue, so one user could starve analysis for
everyone. Detection re-runs and enrichment requests had the same problem on a smaller scale.

**Fix:** `apps/core/throttling.JobCreateThrottle` is a per-user scoped throttle that applies
**only to POST**, so the UI's GET polling is unaffected. It applies to:
- packet views: 30/min (`PACKET_VIEW_THROTTLE_RATE`);
- detection re-runs: 10/hour (`DETECTION_RUN_THROTTLE_RATE`);
- enrichment: 60/hour (`ENRICHMENT_THROTTLE_RATE`).

Regression test: `test_job_creating_posts_are_throttled_but_reads_are_not`.

### 4.2 Sandbox received platform secrets (high impact, needs a parser exploit first)
`analysis-worker` loaded the full `.env`, including `DJANGO_SECRET_KEY`. A code-execution bug
in a capture parser would have let an attacker forge a session cookie for any user, including
an admin. It also exposed `AUDIT_ANCHOR_KEY`, which defeats the off-host anchors;
`METRICS_TOKEN`; the AbuseIPDB key; and `DEMO_PASSWORD`.

**Fix:** `docker-compose.yml` overrides all five in the sandbox's environment. Nothing on the
analysis queue signs sessions, HMACs anchors, serves metrics, calls AbuseIPDB or seeds
users, so this costs nothing. Verified with `docker compose config`.

## 5. Residual risks and recommendations

| # | Risk | Recommendation |
|---|---|---|
| R1 | **The sandbox still holds the database owner credentials** (it must load telemetry). A parser exploit could read every case, and could `INSERT` audit rows (`UPDATE`/`DELETE` are blocked by trigger). | Give `analysis-worker` its own PostgreSQL role, with `INSERT`/`SELECT`/`DELETE` on telemetry, analysis, detections and notifications tables only, and `INSERT` on the audit table through a `SECURITY DEFINER` function that computes the chain hash itself. This is the most valuable next hardening step. |
| R2 | Parser CVEs in Zeek, Suricata and TShark. | Rebuild the analysis image monthly and on advisories (`docker compose build --pull analysis-worker`). The pinned versions are recorded in every report's methodology. |
| R3 | Members can suppress detections in their own case, which could hide activity. | This is by design for triage velocity. Suppressions need a reason, are audited, are listed on the Allowlist page, and suppressed detections stay one click away ("Show N suppressed") and are counted in reports. Review the `suppression.created` audit events periodically. |
| R4 | Enrichment cache rows (`/api/intel/enrichments/<id>/`) are not case-scoped, and ids are sequential. Any signed-in user can enumerate which public IPs were enriched, and their reputation, though not which case they belong to. | Low: public reputation data about public IPs. If the list of enriched IPs is itself sensitive, return 404 unless the caller can see a case with a sighting or connection for that IP. |
| R5 | TShark output for a very large flow is buffered in worker memory before truncation. | Bounded by the container's 4 GiB limit and the timeout. If huge single flows are common, add `-c` frame caps derived from the connection's packet count. |
| R6 | A draft report's digest changes as the case changes. | Intended. Only final reports carry a stable digest, and the UI says so. |
| R7 | Demo mode seeds four accounts with one shared password. | `seed_demo_users` and `seed_demo_investigation` refuse to run unless `DEMO_MODE=true`. The hardening checklist requires `DEMO_MODE=false` in production. |

## 6. Hosted demo mode (Render + Neon + GitHub Pages)

The hosted build (`docs/deploy-render.md`) trades isolation for a free single-container
deployment. Everything above describes the Compose stack. In hosted mode these differ:

| # | Risk | Status / recommendation |
|---|---|---|
| H1 | **No parser sandbox.** Zeek, Suricata and TShark run as subprocesses of the API, as the same uid. They have a stripped environment, a timeout and an address-space limit, but no network isolation and no read-only filesystem. A parser exploit could read the API's secrets through `/proc/<api pid>/environ` and reach the database with the API's credentials. Fix §4.2 does not apply here. | Accepted for a **demo with synthetic captures only**. Never upload real evidence to the hosted instance. Rotate `DJANGO_SECRET_KEY` and the Neon password if it was ever exposed to untrusted captures. A real hosted deployment needs the analysis tools in a separate service or a separate uid, with its own database role (see R1). |
| H2 | Bearer sign-in token in `sessionStorage`, readable by any script on the Pages origin. | Mitigated: a CSP `<meta>` tag allows `script-src 'self'` and `connect-src` only to the API origin. The token expires and is revoked on logout. The SPA has no `v-html` (§2.2). Residual risk: an XSS would still let an attacker act as that user until the tab closes. |
| H3 | A public demo password means anyone can upload captures and start jobs. | Mitigated by the 50 MB upload cap, the login and job throttles (§4.1) and `DEMO_MODE` accounts. Throttle state is process-local, so a restart resets it. |
| H4 | Evidence lives on the container's temporary disk. | The custody log records each restore as `restored` followed by verification. Only the bundled demo capture is restored, and only when its SHA-256 matches. |

Earlier phases' residual items still apply: TLS must be terminated in front of `web`, and the
client IP is the proxy's unless it is forwarded (see DEPLOYMENT §3).
