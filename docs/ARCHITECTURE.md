# Tracehound — Architecture

> Working name. Rename freely; nothing depends on it.

Tracehound is a network forensics and threat-hunting platform. An analyst loads packet
captures into an **investigation**. The platform turns those captures into searchable,
correlated network telemetry and detections. It then keeps the trail of evidence that a
forensic report needs.

This document explains how the parts fit together and why. It also records the places
where the original brief was **deliberately changed**.

---

## 1. Design principles

1. **Evidence is immutable and hash-verified.** The original PCAP is never modified,
   re-written or parsed in a process that can write to it. Every derived artifact traces
   back to an evidence SHA-256.
2. **Parse with purpose-built tools, store normalised metadata, read packets on demand.**
   Zeek already does protocol dissection well, and we do not try to beat it. We store
   *connection and protocol metadata* in PostgreSQL. Individual packets are read straight
   from the original PCAP when an analyst asks for them.
3. **Untrusted input is processed in an isolated sandbox.** PCAP parsers (Zeek, TShark,
   Suricata) have a long CVE history. They run in a separate container with no internet
   egress, a read-only evidence mount, dropped capabilities and resource limits.
4. **Observed fact ≠ detection hypothesis ≠ analyst conclusion.** The data model keeps
   these three apart, all the way into the report.
5. **No fake features.** A module either works end-to-end (backend, UI, tests, docs) or it
   does not appear in the navigation as usable.

---

## 2. Changes to the brief

| Brief said | Decision | Why |
|---|---|---|
| Scapy **and** Zeek **and** TShark **and** PyShark for analysis | **Zeek** = primary bulk analyser. **TShark** = on-demand packet inspection and stream following. **Scapy** = generating the lab/demo PCAPs only. **PyShark dropped.** | Four parsers mean four failure modes and four performance profiles. Scapy is roughly 100× slower than Zeek on large captures and loads packets into Python memory. PyShark is a slow wrapper around TShark. Each remaining tool now has exactly one job. |
| Separate `zeek` and `suricata` containers | One **`analysis-worker`** image that bundles Zeek, TShark and Suricata, driven by Celery | Here these tools run as batch jobs over a file, not as long-running sensors. Separate daemon containers would need a job protocol of their own. One sandboxed worker image is simpler and easier to lock down. |
| `frontend` + `nginx` containers | One **`web`** container: Nginx serves the built Vue SPA and reverse-proxies `/api` | The frontend is static files after the build. A Node runtime in production adds attack surface and buys nothing. |
| JWT authentication | **Django session + CSRF** for the SPA (same-origin behind Nginx). **API tokens** for programmatic access (Phase 7). | A JWT in `localStorage` can be stolen by any XSS. JWT revocation is also awkward. A same-origin SPA does not need it. |
| Elasticsearch/OpenSearch | **Not adopted.** PostgreSQL with targeted indexes (B-tree, GIN/trigram, BRIN on time) | OpenSearch needs about 2 GB of heap, its own security hardening and index lifecycle management. PostgreSQL handles tens of millions of connection rows on one node. Revisit only if a measured workload proves it too slow. |
| Live capture (Module A.2) | **Deferred to Phase 7, optional.** It will be a separate "sensor" container that writes rotated PCAPs into the ingest directory. | Live capture needs `NET_RAW`/`NET_ADMIN` and host networking. That is the most dangerous privilege in the system, and it adds little to a demo. Ingesting rotated PCAPs reuses the whole pipeline unchanged. |
| 25 "advanced capabilities" | Cut to the ones that make an investigation credible. See §8. | Depth beats breadth. Hiring managers notice a shallow feature list. |
| Demo video, screenshots | Your deliverables, not code. | — |

---

## 3. System context

```
                    ┌──────────────── edge network ────────────────┐
  Browser ──HTTPS──▶│  web (nginx-unprivileged)                    │
                    │   • serves Vue SPA                           │
                    │   • proxies /api, /admin → backend           │
                    └───────────────┬──────────────────────────────┘
                                    │
                    ┌───────────────▼──────────── internal network (no egress) ───┐
                    │  backend (Django + DRF, gunicorn)                           │
                    │   • auth, RBAC, investigations, evidence, audit, API        │
                    │        │                     │                              │
                    │        ▼                     ▼                              │
                    │   postgres              redis (broker + cache)              │
                    │        ▲                     │                              │
                    │        │      ┌──────────────┴────────────┐                 │
                    │   worker (Celery, "default" queue)   analysis-worker        │
                    │   • IOC enrichment*, reports        (Celery, "analysis" q)  │
                    │   • notifications                   • Zeek, TShark, Suricata│
                    │                                     • evidence: READ-ONLY   │
                    │   beat (scheduler, Phase 4+)        • no egress, cap_drop   │
                    └─────────────────────────────────────────────────────────────┘
   * IOC enrichment is the only outbound call, and only through ENRICHMENT_PROXY (an operator-run
     allowlisting proxy). Without one, enrichment is unavailable; nothing else leaves the host.

  Volumes:  evidence (write: backend only │ read-only: analysis-worker)
            artifacts (write: analysis-worker │ read: backend)
            pgdata, redisdata
```

### Request flow: upload → analysis → investigation

1. **Upload** (`backend`). The file streams to a quarantine path. MD5, SHA-1 and SHA-256
   are computed *while streaming*, so the file is read once. Magic bytes are checked:
   pcap `a1b2c3d4`/`d4c3b2a1` (plus the nanosecond variants) or pcapng `0a0d0d0a`. The file
   is then moved atomically to `evidence/<sha256-prefix>/<evidence-uuid>.pcap`, set
   read-only, and recorded as an `Evidence` row and a `CustodyEvent`.
2. **Queue.** An `AnalysisJob` row is created and a Celery task goes to the `analysis`
   queue. The task is idempotent: its key is `(evidence_id, pipeline_version)`.
3. **Analyse** (`analysis-worker`). The worker re-verifies the SHA-256 and refuses to run
   on a mismatch. It runs Zeek with JSON logs (`conn`, `dns`, `http`, `ssl`, `x509`,
   `files`, `weird`, `notice`) and Suricata (EVE JSON). Each stage reports progress through
   the job row.
4. **Normalise.** Python loaders bulk-insert the logs (`COPY`) into normalised tables:
   `Connection`, `DnsEvent`, `HttpEvent`, `TlsEvent`, `ExtractedFile`, `SensorAlert`.
   Every row carries the Zeek `uid` and the evidence FK.
5. **Detect.** The detection engine (plain Python, behavioural) runs SQL aggregations
   over the normalised tables and writes `Detection` rows that link to their
   supporting events.
6. **Investigate** (`backend` + SPA). Explorers query the normalised tables. "Show packets"
   and "Follow stream" call TShark in the analysis worker, with a display filter built from
   the connection's 5-tuple and time window. The packets always come from the original
   evidence file.

---

## 4. Backend module boundaries

Django apps live under `backend/apps/`. Views and Celery tasks stay thin: they validate,
authorise and call a **service**. Analysis logic never lives in a view or task body.

| App | Owns | Phase |
|---|---|---|
| `core` | health checks, shared model mixins, pagination, error format | 1 |
| `accounts` | custom `User`, global roles, session auth endpoints | 1 |
| `audit` | append-only, hash-chained `AuditEvent` log | 1 |
| `investigations` | `Investigation`, membership, status workflow, notes | 1–2 |
| `evidence` | `Evidence`, hashing, storage, `CustodyEvent` | 2 |
| `analysis` | `AnalysisJob`, pipeline orchestration, Zeek/TShark/Suricata adapters, loaders | 3 |
| `telemetry` | normalised network event tables plus query API (explorer, hunting) | 3, 5 |
| `detections` | detection rules, engine, `Detection`, suppression/allowlist, ATT&CK map | 4 |
| `intel` | IOC model, matching, enrichment providers (cached, rate-limited) | 4 |
| `reports` | report assembly, PDF/JSON/CSV export | 6 |

### Roles (global) and case membership

| Role | Can |
|---|---|
| `admin` | everything, user management, system configuration, sees all investigations |
| `lead` | create investigations, manage members of cases they lead, reopen closed cases |
| `analyst` | create investigations, work on cases they are a member of |
| `viewer` | read-only on cases they are a member of (managers, auditors) |

Access to an investigation = admin **or** creator **or** case lead **or** member.
Evidence inherits the permissions of its investigation.

### Audit log

`AuditEvent` is **append-only** at two layers:

- The application: `save()` refuses updates and `delete()` is disabled.
- The database: a PostgreSQL trigger rejects `UPDATE`/`DELETE` on the table.

Each event stores `hash = SHA-256(canonical_json(event) || prev_hash)`. Writes are
serialised with a transaction-scoped advisory lock, so the chain is linear.
`manage.py verify_audit_chain` and `GET /api/audit/verify/` recompute the chain and report
the first broken link. This shows tampering; it cannot prevent a DB superuser from
rewriting the whole chain. Signed chain-head anchors (`manage.py anchor_audit_chain`,
DEPLOYMENT.md §6), shipped off-host, close that gap.

---

## 5. Data volume strategy

A 1 GB PCAP of typical enterprise traffic yields roughly 0.5–2 M Zeek `conn` records.

- Store **one row per connection/transaction**, never per packet.
- Index hot filters: `(evidence_id, ts)`, `src_ip`, `dst_ip`, `dst_port`, and the Zeek
  `uid`. Use GIN trigram on `dns.query` and `http.host`, and BRIN on `ts` for range scans.
- `inet` columns for IPs, so CIDR queries (`<<=`) use GiST indexes.
- Load with PostgreSQL `COPY`, not the ORM, for bulk inserts.
- Partition telemetry tables by investigation only if measurements show we need it.

---

## 6. Detection approach

Detections are **behavioural and explainable**, not black-box scores. Each rule:

- is a Python class with a stable ID, ATT&CK technique(s), tunable parameters (stored in
  the DB, editable by admins), and documented limitations;
- produces `Detection` rows with severity, confidence, entities, time window, links to
  supporting `Connection`/`DnsEvent` rows, an explanation string built from the actual
  numbers ("43 distinct destination ports on 10.0.0.5 within 12 s"), and recommended next
  steps;
- respects allowlists and suppressions.

Examples of signal and tuning: beaconing uses inter-arrival jitter (coefficient of
variation), not plain counts. DNS tunnelling combines label entropy, query length,
unique-subdomain cardinality per parent domain, and TXT/NULL record ratio. Port scans
count distinct `(dst_ip, dst_port)` pairs with a high `REJ`/`S0` conn-state ratio.

Suricata gives signature detections alongside these. A bundled ruleset
(`apps/analysis/suricata/tracehound.rules`, SIDs 9100001–9100008) always runs. ET Open is
optional: `make rules-update` downloads it on the host into the `suricata-rules` volume, which
the analysis worker mounts read-only, so the sandbox itself never needs egress. Each
analysis run records the rule files and the EVE log's SHA-256 for the report's methodology.

Implemented rules (`apps/detections/rules/`): `port_scan`, `beaconing`, `dns_tunnel`,
`dga_activity`, `data_exfiltration`, `long_connection`, `brute_force`, `suspicious_tls`,
`executable_download`, `suricata` and `ioc_match`. A detection's fingerprint is
`sha256(rule_id + finding key)`, so re-runs update rows in place and never lose a triage
verdict. A re-run deletes only stale detections that are still open and untriaged.

---

## 7. Security model (summary)

- PCAP parsers run in a sandbox: `analysis-worker` is non-root, has `cap_drop: ALL`,
  `no-new-privileges`, a read-only root filesystem, a CPU/memory/pids limit, no egress,
  and per-job timeouts.
- Extracted files are written with mode `0400` into a non-executable volume, served only
  as `application/octet-stream` with `Content-Disposition: attachment` (or zipped with a
  password), and never executed or previewed server-side.
- Uploads: size cap, magic-byte validation, server-generated filenames (no user-supplied
  paths), and streaming to disk.
- HTTP: session cookies `HttpOnly`, `Secure` and `SameSite=Lax`; CSRF enforced; CSP and
  security headers from Nginx; DRF throttling on login.
- Secrets only come from the environment, and `.env` is never committed.

---

## 8. Phase plan (revised)

| Phase | Scope | Status |
|---|---|---|
| 1 Foundation | Compose infra, Django/DRF, auth, roles, audit chain, investigations and workflow, Vue shell, tests, CI | **done** |
| 2 Evidence | streaming upload, multi-hash, magic validation, storage, custody log, notes | **done** |
| 3 Analysis | analysis-worker image, Zeek pipeline, loaders, job progress, lab PCAP generator (Scapy) | **done** |
| 4 Detection & intel | rule engine with 9 behavioural rules, Suricata (bundled + optional ET Open), IOC model, matching and retro-hunt, AbuseIPDB enrichment | **done** |
| 5 Workspace | explorers incl. Suricata alerts, packet list / follow-stream / frame dissection (TShark), host graph, timeline, stack-counting hunts | **done** |
| 6 Reporting | report builder, SHA-256-sealed final snapshots, PDF/JSON/CSV, guided demo investigation | **done** |
| 7 Enterprise | API tokens, notifications, allowlist/suppression UI, optional live-capture sensor | **done** |
| 8 Production | security review ([SECURITY_REVIEW.md](SECURITY_REVIEW.md)), load test, backups, monitoring, deployment guide | **done** |

Each phase ends with passing tests and an updated README.
