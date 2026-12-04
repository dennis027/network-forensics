#!/bin/sh
# Render web service entrypoint. One process serves the API and runs every task on its own
# background threads (config/inprocess.py); hosted_boot runs on a thread once it is up.
set -e
mkdir -p "${EVIDENCE_ROOT:-/data/evidence}" "${ARTIFACTS_ROOT:-/data/artifacts}"

# CI migrates Neon before it triggers a deploy; running it here too is a no-op then, and
# covers a manual deploy from the Render dashboard.
python manage.py migrate --noinput

# ONE worker: the task threads and the process-local cache must be shared by every request.
exec gunicorn config.wsgi:application -c /app/deploy/gunicorn_render.py
