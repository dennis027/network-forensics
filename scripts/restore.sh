#!/usr/bin/env bash
# Restore a backup made by scripts/backup.sh. DESTRUCTIVE: replaces the database and the
# evidence/artifacts volumes of the target compose project.
#
#   scripts/restore.sh <backup-dir> --project <compose-project> --yes
#
# The target project must be named on the command line: there is deliberately no default
# and the environment is ignored, so a mistyped or unset variable cannot aim this at
# production. Rehearse into a scratch project first:
#   scripts/restore.sh backups/<stamp> --project th-restore-test --yes
#
# Afterwards it re-verifies the audit hash chain, checks the backup's audit anchor, and
# re-hashes every evidence file. A restore that fails those checks exits non-zero.
set -euo pipefail

cd "$(dirname "$0")/.."
USAGE="usage: scripts/restore.sh <backup-dir> --project <compose-project> --yes"
SRC="${1:?$USAGE}"
[ "${2:-}" = "--project" ] && [ -n "${3:-}" ] || { echo "$USAGE"; exit 2; }
PROJECT="$3"
[ "${4:-}" = "--yes" ] || { echo "Refusing to run without --yes (this replaces all data)."; exit 2; }
SRC="$(cd "$SRC" && pwd)"
set -a; . ./.env; set +a
export COMPOSE_PROJECT_NAME="$PROJECT"
COMPOSE=(docker compose -p "$PROJECT")

echo "TARGET PROJECT: $PROJECT"
if docker volume inspect "${PROJECT}_pgdata" >/dev/null 2>&1; then
  echo "Existing data in '$PROJECT' WILL BE REPLACED:"
  "${COMPOSE[@]}" exec -T postgres psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc \
    "select (select count(*) from investigations_investigation) || ' investigations, ' || \
            (select count(*) from audit_auditevent) || ' audit events'" 2>/dev/null || true
  if [ -t 0 ]; then
    read -r -p "Type the project name to confirm: " answer
    [ "$answer" = "$PROJECT" ] || { echo "Aborted."; exit 2; }
  fi
fi

echo "Checking backup checksums"
(cd "$SRC" && sha256sum -c --quiet SHA256SUMS)

echo "Stopping application services in '$PROJECT' (data stores stay up)"
"${COMPOSE[@]}" stop web backend worker analysis-worker ingest 2>/dev/null || true
"${COMPOSE[@]}" up -d postgres redis
until "${COMPOSE[@]}" exec -T postgres pg_isready -U "$POSTGRES_USER" -d postgres >/dev/null 2>&1; do sleep 1; done

echo "Restoring database $POSTGRES_DB"
"${COMPOSE[@]}" exec -T postgres psql -U "$POSTGRES_USER" -d postgres -v ON_ERROR_STOP=1 -q \
  -c "DROP DATABASE IF EXISTS \"$POSTGRES_DB\" WITH (FORCE)" -c "CREATE DATABASE \"$POSTGRES_DB\""
"${COMPOSE[@]}" exec -T postgres pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --no-owner --exit-on-error \
  < "$SRC/database.dump"

for key in evidence artifacts; do
  archive="$(ls "$SRC/$key".tar* 2>/dev/null | head -n1 || true)"
  [ -n "$archive" ] || continue
  vol="${PROJECT}_${key}"
  docker volume create --label "com.docker.compose.project=$PROJECT" \
    --label "com.docker.compose.volume=$key" "$vol" >/dev/null
  echo "Restoring volume $key -> $vol"
  docker run --rm --network none -v "$vol:/dst" -v "$SRC:/src:ro" alpine:3.20 \
    sh -c "find /dst -mindepth 1 -delete && tar -C /dst -xpf /src/$(basename "$archive") && chown -R 10001:10001 /dst"
done

echo "Running migrations (no-op for a same-version restore)"
"${COMPOSE[@]}" run --rm migrate >/dev/null

echo "Verifying"
"${COMPOSE[@]}" run --rm --no-deps -v "$SRC/audit-anchor.json:/tmp/anchor.json:ro" backend sh -c \
  "python manage.py verify_audit_chain && python manage.py verify_audit_anchors /tmp/anchor.json && python manage.py verify_all_evidence"

echo "Restore complete. Start the stack with: docker compose -p $PROJECT up -d"
