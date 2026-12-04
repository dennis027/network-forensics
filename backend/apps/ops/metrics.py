"""Prometheus metrics at ``GET /api/metrics``.

Scrapers authenticate with ``Authorization: Bearer $METRICS_TOKEN``; platform admins can
also read it from a signed-in session. Values are computed per scrape from cheap
aggregate queries: there is no in-process state, so any gunicorn worker can answer.
"""

import hmac
import logging
import time

import redis
from django.apps import apps
from django.conf import settings
from django.db import connection
from django.db.models import Count, Sum
from django.http import HttpResponse
from rest_framework.permissions import BasePermission
from rest_framework.views import APIView

logger = logging.getLogger(__name__)

QUEUES = ("default", "analysis")


def _escape(value) -> str:
    return str(value).replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


class Registry:
    def __init__(self):
        self.lines: list[str] = []

    def metric(self, name, kind, help_text, samples):
        self.lines.append(f"# HELP {name} {help_text}")
        self.lines.append(f"# TYPE {name} {kind}")
        for labels, value in samples:
            label_str = ",".join(f'{k}="{_escape(v)}"' for k, v in labels.items())
            self.lines.append(f"{name}{{{label_str}}} {value}" if label_str else f"{name} {value}")

    def render(self) -> str:
        return "\n".join(self.lines) + "\n"


def _grouped(model_label, field, **filters):
    try:
        model = apps.get_model(model_label)
    except LookupError:
        return None
    qs = model.objects.filter(**filters).values(field).annotate(n=Count("pk")).order_by()
    return {row[field]: row["n"] for row in qs}


def collect() -> str:
    from apps.audit.models import AuditEvent
    from apps.evidence.models import Evidence
    from apps.investigations import workflow

    r = Registry()
    started = time.monotonic()

    by_status = {s: 0 for s, _ in workflow.STATUS_CHOICES}
    by_status.update(_grouped("investigations.Investigation", "status") or {})
    r.metric("tracehound_investigations", "gauge", "Investigations by status.",
             [({"status": s}, n) for s, n in sorted(by_status.items())])

    evidence = Evidence.objects.aggregate(n=Count("pk"), size=Sum("size_bytes"))
    r.metric("tracehound_evidence_files", "gauge", "Evidence files stored.", [({}, evidence["n"])])
    r.metric("tracehound_evidence_bytes", "gauge", "Total size of stored evidence.", [({}, evidence["size"] or 0)])
    integrity = _grouped("evidence.Evidence", "integrity_status") or {}
    r.metric("tracehound_evidence_integrity", "gauge", "Evidence by last integrity check result.",
             [({"result": k}, integrity.get(k, 0)) for k in ("verified", "mismatch", "missing")])

    jobs = _grouped("analysis.AnalysisJob", "status")
    if jobs is not None:
        r.metric("tracehound_analysis_jobs", "gauge", "Analysis jobs by status.",
                 [({"status": s}, jobs.get(s, 0)) for s in ("queued", "running", "succeeded", "failed")])

    detections = _grouped("detections.Detection", "severity")
    if detections is not None:
        r.metric("tracehound_detections", "gauge", "Detections by severity.",
                 [({"severity": s}, n) for s, n in sorted(detections.items())])

    r.metric("tracehound_audit_events_total", "counter", "Audit events recorded.",
             [({}, AuditEvent.objects.count())])
    users = _grouped("accounts.User", "is_active") or {}
    r.metric("tracehound_users", "gauge", "User accounts.",
             [({"active": "true"}, users.get(True, 0)), ({"active": "false"}, users.get(False, 0))])

    try:
        with connection.cursor() as cur:
            cur.execute("SELECT pg_database_size(current_database())")
            db_bytes = cur.fetchone()[0]
        r.metric("tracehound_database_bytes", "gauge", "PostgreSQL database size.", [({}, db_bytes)])
        db_up = 1
    except Exception:  # noqa: BLE001 - a scrape must not fail because one probe did
        logger.exception("metrics: database probe failed")
        db_up = 0
    r.metric("tracehound_up", "gauge", "Dependency reachable (1) or not (0).", [({"dependency": "database"}, db_up)])

    try:
        client = redis.Redis.from_url(settings.REDIS_URL, socket_timeout=2)
        depths = [({"queue": q}, client.llen(q)) for q in QUEUES]
        r.metric("tracehound_queue_depth", "gauge", "Celery tasks waiting per queue.", depths)
        redis_up = 1
    except redis.RedisError:
        logger.exception("metrics: redis probe failed")
        redis_up = 0
    r.metric("tracehound_up", "gauge", "Dependency reachable (1) or not (0).", [({"dependency": "redis"}, redis_up)])

    r.metric("tracehound_scrape_duration_seconds", "gauge", "Time taken to compute these metrics.",
             [({}, round(time.monotonic() - started, 4))])
    return r.render()


def _scrape_token_ok(request) -> bool:
    expected = settings.METRICS_TOKEN
    header = request.META.get("HTTP_AUTHORIZATION", "")
    if not expected or not header.lower().startswith("bearer "):
        return False
    return hmac.compare_digest(header[7:].strip().encode(), expected.encode())


class MetricsAccess(BasePermission):
    def has_permission(self, request, view):
        if _scrape_token_ok(request):
            return True
        user = request.user
        return bool(user and user.is_authenticated and user.is_platform_admin)


class MetricsView(APIView):
    permission_classes = [MetricsAccess]
    schema = None  # plain-text exposition format, not part of the JSON API

    def get(self, request):
        return HttpResponse(collect(), content_type="text/plain; version=0.0.4; charset=utf-8")
