# Deploying Tracehound

This guide takes you from a fresh host to a production deployment. That covers TLS, secrets,
backups, monitoring, audit anchoring and upgrades. For the design, see
[ARCHITECTURE.md](ARCHITECTURE.md); for capacity numbers, see [PERFORMANCE.md](PERFORMANCE.md).

## 1. Host requirements

- Linux with Docker Engine 24+ and Compose v2.
- 4 vCPU and 8 GiB RAM minimum. Add RAM for PostgreSQL if cases routinely exceed 10 M
  connections (see the sizing guide in PERFORMANCE.md).
- Disk: about 3× the capture volume you expect to keep. That is the evidence itself, about
  0.5× for telemetry in PostgreSQL, and about 0.5× for Zeek logs and artifacts. Keep the Docker
  data root on encrypted storage: it holds evidence.
- A reverse proxy for TLS (Caddy, nginx, Traefik or a load balancer). Tracehound's `web`
  container speaks plain HTTP and binds to `127.0.0.1` by default.

## 2. Configure

```bash
cp .env.example .env
python3 -c 'import secrets; print(secrets.token_urlsafe(50))'   # repeat once per secret
```

Set every `CHANGE_ME` value in `.env`. For production also set:

| Variable | Production value | Why |
|---|---|---|
| `DJANGO_DEBUG` | `false` | Never expose tracebacks. |
| `DJANGO_SECURE_COOKIES` | `true` | Session and CSRF cookies are only sent over HTTPS. |
| `DJANGO_ALLOWED_HOSTS` | `tracehound.example.org,backend` | Your public hostname, plus `backend` for internal health checks. |
| `DJANGO_CSRF_TRUSTED_ORIGINS` | `https://tracehound.example.org` | Must match the browser origin exactly. |
| `DEMO_MODE` | `false` | Never seed demo accounts in production. |
| `DJANGO_ADMIN_ENABLED` | `false`, unless you need `/admin/` | Smaller attack surface. |
| `METRICS_TOKEN` | a random secret | Lets Prometheus scrape `/api/metrics`. |
| `AUDIT_ANCHOR_KEY` | a random secret, stored **off** the DB host | Signs audit-chain anchors (§6). |
| `EVIDENCE_MAX_BYTES` | default 2 GiB | nginx also caps the upload route at 2 GiB. |

`.env` holds every secret. Make it `chmod 600`, never commit it, and back it up separately and
encrypted (the data backups deliberately leave it out).

## 3. TLS in front of the `web` container

Terminate TLS at your proxy and forward to `127.0.0.1:8088`. It must:

- set `X-Forwarded-Proto: https`; Django uses it to know the request was secure;
- allow request bodies up to 2 GiB with request buffering off on
  `/api/investigations/<id>/evidence/` (the evidence upload route), and use a 15-minute read
  timeout there;
- add `Strict-Transport-Security: max-age=31536000` once you are sure HTTPS works.

A minimal Caddyfile:

```
tracehound.example.org {
    request_body { max_size 2GB }
    reverse_proxy 127.0.0.1:8088 {
        transport http { read_timeout 15m write_timeout 15m }
    }
    header Strict-Transport-Security "max-age=31536000"
}
```

## 4. First start

```bash
make up                                                   # builds and starts the stack
docker compose -p tracehound run --rm backend python manage.py createsuperuser
```

Sign in, open **Users & Access**, and create named accounts with the least role each person
needs (`viewer` for managers and auditors). Then verify the audit log from **Audit Log →
Verify chain**, or with `make verify-audit`.

Check the stack is healthy:

```bash
docker compose -p tracehound ps          # every service "healthy"
curl -fsS https://tracehound.example.org/api/health/
```

## 5. Backups

`scripts/backup.sh` writes these files to `backups/<UTC timestamp>/`:

- a `pg_dump` of the database;
- a tar of the evidence volume and the artifacts volume;
- the audit-chain head at backup time;
- a `SHA256SUMS` manifest.

The database is dumped *before* the volumes. Evidence is append-only, so every evidence row
in the dump has its file in the archive.

```bash
COMPOSE_PROJECT_NAME=tracehound scripts/backup.sh /srv/backups/tracehound/$(date -u +%F)
```

Run it from cron at least daily, and copy the directory off the host. Encrypt it: it contains
evidence.

**Restore is destructive.** `scripts/restore.sh` replaces the database and both volumes of
the project you name. There is no default target, so you must pass `--project` explicitly.
In a terminal it also asks you to type the project name to confirm.

```bash
# Rehearse first, into a scratch project. This does not touch production.
scripts/restore.sh /srv/backups/tracehound/2026-12-04 --project th-restore-test --yes
docker compose -p th-restore-test down -v        # clean up the rehearsal

# Real restore, only when you mean it:
scripts/restore.sh /srv/backups/tracehound/2026-12-04 --project tracehound --yes
```

After restoring, the script runs three checks and exits non-zero if any fails:

1. it re-verifies the audit hash chain;
2. it checks the backup's audit anchor;
3. it re-hashes every evidence file (each check is custody-logged).

Rehearse a restore every quarter: a backup you have never restored is not a backup.

## 6. Audit-chain anchoring

The hash chain detects edits to the audit log. It cannot stop a database superuser from
rewriting the whole chain. To close that gap, copy the chain head somewhere the database
cannot write to, on a schedule:

```bash
# hourly from cron; ship the file to WORM storage, a log pipeline or a ticket system
docker compose -p tracehound exec -T backend python manage.py anchor_audit_chain >> /srv/anchors/tracehound.jsonl

# at audit time, or after an incident
docker compose -p tracehound run --rm -v /srv/anchors:/a:ro backend \
  python manage.py verify_audit_anchors /a/tracehound.jsonl
```

When `AUDIT_ANCHOR_KEY` is set, each anchor carries an HMAC, so someone with only database
access cannot regenerate the anchor file. Keep that key off the database host.

## 7. Monitoring

`GET /api/metrics` serves the Prometheus text format. It covers:

- investigations by status;
- evidence count, bytes and integrity results;
- analysis jobs by status, and detections by severity;
- audit event total and the database size;
- Celery queue depth;
- reachability of PostgreSQL and Redis.

```yaml
# prometheus.yml
scrape_configs:
  - job_name: tracehound
    scheme: https
    metrics_path: /api/metrics
    authorization: { type: Bearer, credentials_file: /etc/prometheus/tracehound_token }
    static_configs: [{ targets: ["tracehound.example.org"] }]
```

Suggested alerts:

| Alert | Expression |
|---|---|
| Evidence integrity failure | `tracehound_evidence_integrity{result!="verified"} > 0` |
| Dependency down | `tracehound_up == 0` |
| Analysis backlog | `tracehound_queue_depth{queue="analysis"} > 5` for 30 m |
| Failed analyses | `increase(tracehound_analysis_jobs{status="failed"}[1h]) > 0` |

Schedule `python manage.py verify_all_evidence` weekly. It re-hashes every capture and exits
non-zero on any mismatch. Container logs go to Docker's json-file driver (10 MB × 5 per
service); ship them to your log platform.

## 8. API tokens

Users create personal tokens from the lock icon at the bottom of the sidebar (**API tokens**). Calls
authenticate with `Authorization: Bearer th_…`.

- A token acts with its owner's role. Read-only tokens refuse every change.
- Default lifetime is 30 days; `API_TOKEN_MAX_DAYS` caps it.
- Only a SHA-256 of each token is stored, and every creation and revocation is audited.
- A token cannot create or revoke tokens: that needs a signed-in browser session.
- Deactivating a user disables all their tokens immediately.

## 9. Optional live capture

This is off by default. The sensor is the most privileged container: it needs host
networking plus `NET_RAW`/`NET_ADMIN`. Enable it only on a host with a dedicated SPAN or
mirror interface.

```bash
# .env
SENSOR_INTERFACE=eth1                 # the mirror port on the host
SENSOR_INVESTIGATION=INV-2026-00042   # case that receives live captures (create it first)
SENSOR_ROTATE_SECONDS=300             # one evidence file per 5 minutes
SENSOR_RING_FILES=288                 # 24 h ring on the ingest volume

docker compose -p tracehound --profile sensor up -d
```

tcpdump drops to `nobody` once the interface is open. The `ingest` service picks up each
*finished* file (it never takes the newest one, nor files modified in the last 30 s). Each file
then becomes ordinary evidence, with hashing, custody and automatic analysis, under the
service user `sensor`. That user can never sign in.

## 10. Detection, signatures and enrichment

**Home networks.** Every detection rule and Suricata's `HOME_NET` decide "inside" from
`DETECTION_HOME_NETS` (default: RFC 1918 + `fc00::/7`). Set it to your real address plan, or
exfiltration and scan rules will misjudge direction. After changing it, re-run the rules from
**Detections → Re-run rules** on each open investigation.

**Suricata rules.** A small bundled ruleset always runs. To add ET Open:

```bash
make rules-update      # downloads on the HOST into the suricata-rules volume
```

The analysis worker mounts that volume read-only and never needs internet access. Newly
analysed captures pick up the rules; to apply them to old captures, re-run analysis on the
evidence. Each run's rule files and EVE-log hash are recorded in the report's methodology.

**Rule tuning.** Admins can change thresholds or disable a rule under **Detections → Rules**.
Every change is audited. Analysts suppress recurring benign activity (scanners, update
servers) per case; leads and admins can create global allowlist entries (an IP, a CIDR no wider
than /8, or a domain), optionally with an expiry. All of them are listed, and revocable, under
**Detections → Allowlist**.

**AbuseIPDB enrichment (optional).** It is off unless `ABUSEIPDB_API_KEY` is set. It runs only
when an analyst clicks *Enrich*, and only ever sends public IPv4/IPv6 addresses. Results are
cached for `ENRICHMENT_TTL_HOURS`, and `ABUSEIPDB_DAILY_LIMIT` caps the calls per day. The
workers have **no egress** (`internal: true` network). To allow it, run an allowlisting forward
proxy that permits only `api.abuseipdb.com:443`, attach it to both the `internal` network and an
outbound network, and set:

```bash
ENRICHMENT_PROXY=http://egress-proxy:3128
```

Without a proxy, enrichment requests fail with a clear error and nothing else is affected.

## 11. Demo environment

On a non-production host with `DEMO_MODE=true`:

```bash
make demo     # lab capture + demo accounts + guided investigation "Lab: compromised workstation, C2 and data theft"
```

Sign in as `lead`. The investigation shows a **Guided demo** checklist: triage → pivot to
packets → graph → hunt → IOCs → timeline → finalised PDF report. The lab capture is synthetic
(Scapy, documentation address ranges); its ground truth is `GROUND_TRUTH` in `backend/apps/analysis/lab/generator.py`. Never run this on
production: the seeded accounts share `DEMO_PASSWORD`.

## 12. Upgrades

1. Run `scripts/backup.sh`.
2. `git pull`, then read the release notes for new `.env` variables (diff against
   `.env.example`).
3. Run `docker compose -p tracehound up -d --build`. The `migrate` service applies database
   migrations before the backend starts.
4. Run `make verify-audit`, then sign in and open an existing investigation.

Downgrades are not supported once migrations have run: restore the pre-upgrade backup instead.

## 13. Hardening checklist

- [ ] HTTPS only, HSTS on, `DJANGO_SECURE_COOKIES=true`
- [ ] `DEMO_MODE=false`; no demo accounts exist (`Users & Access`)
- [ ] `/admin/` disabled, or reachable only from an admin network
- [ ] `.env` is `0600`, backed up encrypted, and not in Git
- [ ] Docker data root on encrypted disk; backups encrypted and stored off-host
- [ ] Daily backups, and a restore rehearsal done this quarter
- [ ] Hourly audit anchors shipped off-host; `AUDIT_ANCHOR_KEY` not on the DB host
- [ ] Prometheus scraping, with alerts for integrity failures and dependency outages
- [ ] Live-capture sensor disabled unless it is needed
- [ ] `DETECTION_HOME_NETS` set to the real address plan
- [ ] Enrichment either off, or behind a proxy that allows only the provider's API host
- [ ] Rule and suppression changes reviewed periodically in the Audit Log
- [ ] Ownership of the deployment and on-call for alerts written down
