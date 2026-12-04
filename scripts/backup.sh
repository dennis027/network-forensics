#!/usr/bin/env bash
# Back up a Tracehound deployment: database, evidence and derived artifacts, plus a
# SHA-256 manifest and the audit-chain head at backup time.
#
#   scripts/backup.sh [output-dir]          default: ./backups/<UTC timestamp>
#
# Consistency: evidence is append-only and never modified, so the database is dumped
# FIRST and the volumes second. Every evidence row in the dump then has its file in the
# archive (the archive may hold a few newer files the dump does not reference; harmless).
#
# Not included: .env (secrets). Back it up separately, encrypted, to a different place.
set -euo pipefail

cd "$(dirname "$0")/.."
PROJECT="${COMPOSE_PROJECT_NAME:-tracehound}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${1:-backups/$STAMP}"
COMPOSE=(docker compose -p "$PROJECT")

set -a; . ./.env; set +a

volume() {  # resolve the real Docker volume name for a compose volume key
  docker volume ls -q --filter "label=com.docker.compose.project=$PROJECT" \
    --filter "label=com.docker.compose.volume=$1" | head -n1
}

mkdir -p "$OUT"
OUT="$(cd "$OUT" && pwd)"
echo "Backing up project '$PROJECT' to $OUT"

echo "- audit chain head"
"${COMPOSE[@]}" exec -T backend python manage.py anchor_audit_chain > "$OUT/audit-anchor.json"

echo "- database (pg_dump custom format)"
"${COMPOSE[@]}" exec -T postgres pg_dump -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Fc --no-owner > "$OUT/database.dump"
"${COMPOSE[@]}" exec -T postgres pg_restore --list < "$OUT/database.dump" > /dev/null  # readable?

for key in evidence artifacts; do
  vol="$(volume "$key")"
  if [ -z "$vol" ]; then echo "- $key: no volume, skipped"; continue; fi
  echo "- volume $key ($vol)"
  # Plain tar for evidence: captures compress poorly and byte-identical files are the point.
  flags="-cf"; ext="tar"
  [ "$key" = artifacts ] && flags="-czf" && ext="tar.gz"
  docker run --rm --network none -v "$vol:/src:ro" -v "$OUT:/out" alpine:3.20 \
    sh -c "tar -C /src $flags /out/$key.$ext . && chown $(id -u):$(id -g) /out/$key.$ext"
done

{
  echo "created_utc=$STAMP"
  echo "project=$PROJECT"
  echo "postgres_db=$POSTGRES_DB"
  docker image inspect --format 'backend_image={{.Id}}' "tracehound/backend:${TAG:-latest}" 2>/dev/null || true
} > "$OUT/backup-info.txt"

(cd "$OUT" && sha256sum database.dump audit-anchor.json backup-info.txt ./*.tar* > SHA256SUMS)
echo "Done. $(du -sh "$OUT" | cut -f1) written; verify later with: (cd $OUT && sha256sum -c SHA256SUMS)"
