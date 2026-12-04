import datetime as dt
from pathlib import Path

from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import connection as db_connection
from django.db import transaction
from django.db.models import Count, Max, Min, Q
from django.http import FileResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, permissions, status, viewsets
from rest_framework import serializers as drf
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analysis import summary
from apps.analysis.models import JobStatus, PacketView, PacketViewKind
from apps.audit import actions
from apps.audit.services import record_event
from apps.core.throttling import JobCreateThrottle
from apps.evidence.models import Evidence
from apps.investigations.models import Investigation

from . import filters, hunting, serializers
from . import graph as graph_module
from .models import (
    Connection,
    DnsEvent,
    ExtractedFile,
    HttpEvent,
    SavedHunt,
    SensorAlert,
    TlsEvent,
    ZeekNotice,
)


class TelemetryViewSet(viewsets.ReadOnlyModelViewSet):
    """Read-only, scoped to investigations the caller can see. Filter with ``investigation``/``evidence``."""

    model = None
    search_fields: list[str] = []
    ordering = ["ts", "id"]

    def get_queryset(self):
        return self.model.objects.visible_to(self.request.user).order_by(*self.ordering)


class ConnectionViewSet(TelemetryViewSet):
    model = Connection
    serializer_class = serializers.ConnectionSerializer
    filterset_class = filters.ConnectionFilter
    ordering_fields = ["ts", "duration", "orig_bytes", "resp_bytes", "dst_port", "src_ip", "dst_ip"]


class DnsViewSet(TelemetryViewSet):
    model = DnsEvent
    serializer_class = serializers.DnsSerializer
    filterset_class = filters.DnsFilter
    ordering_fields = ["ts", "query", "rtt"]


class HttpViewSet(TelemetryViewSet):
    model = HttpEvent
    serializer_class = serializers.HttpSerializer
    filterset_class = filters.HttpFilter
    ordering_fields = ["ts", "host", "status_code", "request_body_len", "response_body_len"]


class TlsViewSet(TelemetryViewSet):
    model = TlsEvent
    serializer_class = serializers.TlsSerializer
    filterset_class = filters.TlsFilter
    ordering_fields = ["ts", "server_name", "not_valid_after"]


class NoticeViewSet(TelemetryViewSet):
    model = ZeekNotice
    serializer_class = serializers.NoticeSerializer
    filterset_class = filters.NoticeFilter
    ordering_fields = ["ts", "name"]


class FileViewSet(TelemetryViewSet):
    model = ExtractedFile
    serializer_class = serializers.FileSerializer
    filterset_class = filters.FileFilter
    ordering_fields = ["ts", "seen_bytes", "mime_type"]

    @extend_schema(responses={(200, "application/octet-stream"): OpenApiTypes.BINARY})
    @action(detail=True, methods=["get"])
    def download(self, request, pk=None):
        """Extracted content, as an attachment only. It is attacker-controlled: never open it on an analyst host."""
        f = self.get_object()
        root = Path(settings.ARTIFACTS_ROOT).resolve()
        path = (root / f.extracted_path).resolve() if f.extracted_path else None
        if path is None or root not in path.parents:
            raise NotFound("This file was not extracted.")
        if not path.is_file():
            raise NotFound("The extracted content is no longer on this server (a hosted demo's disk is "
                           "temporary). Re-run analysis of the capture to carve it again.")
        record_event(actions.ARTIFACT_EXPORTED, actor=request.user, request=request, target=f,
                     investigation=f.investigation,
                     details={"fuid": f.fuid, "sha256": f.sha256, "mime_type": f.mime_type})
        name = f"{f.sha256 or f.fuid}.bin"
        response = FileResponse(open(path, "rb"), as_attachment=True, filename=name,  # noqa: SIM115
                                content_type="application/octet-stream")
        response["Content-Security-Policy"] = "sandbox"
        response["X-Content-Type-Options"] = "nosniff"
        return response


def scoped_investigation(request, value) -> Investigation:
    try:
        return Investigation.objects.visible_to(request.user).get(pk=value)
    except (Investigation.DoesNotExist, ValueError, DjangoValidationError):
        raise NotFound("Investigation not found.") from None


class TelemetrySummaryView(APIView):
    """Counts, time span, protocols, top talkers/ports/queries for one investigation or evidence file."""

    @extend_schema(parameters=[OpenApiParameter("investigation", OpenApiTypes.UUID),
                               OpenApiParameter("evidence", OpenApiTypes.UUID)], responses={200: dict})
    def get(self, request):
        evidence_id = request.query_params.get("evidence")
        investigation_id = request.query_params.get("investigation")
        if evidence_id:
            try:
                ev = Evidence.objects.visible_to(request.user).get(pk=evidence_id)
            except (Evidence.DoesNotExist, ValueError, DjangoValidationError):
                raise NotFound("Evidence not found.") from None
            return Response(summary.compute(evidence_id=ev.pk))
        if investigation_id:
            inv = scoped_investigation(request, investigation_id)
            return Response(summary.compute(investigation_id=inv.pk))
        raise ValidationError({"detail": "Pass investigation or evidence."})


# --- Phase 4/5 additions: alerts, hunting, graph, histogram, packet views ---------------------





FILTERSETS = {"connections": filters.ConnectionFilter, "dns": filters.DnsFilter, "http": filters.HttpFilter,
              "tls": filters.TlsFilter, "files": filters.FileFilter, "alerts": filters.AlertFilter}


class AlertViewSet(TelemetryViewSet):
    model = SensorAlert
    serializer_class = serializers.AlertSerializer
    filterset_class = filters.AlertFilter
    ordering_fields = ["ts", "severity", "signature_id"]


def _scope(request) -> tuple[Investigation | None, Evidence | None]:
    ev_id, inv_id = request.query_params.get("evidence"), request.query_params.get("investigation")
    if ev_id:
        try:
            ev = Evidence.objects.visible_to(request.user).select_related("investigation").get(pk=ev_id)
        except (Evidence.DoesNotExist, ValueError, DjangoValidationError):
            raise NotFound("Evidence not found.") from None
        return ev.investigation, ev
    if inv_id:
        return scoped_investigation(request, inv_id), None
    raise ValidationError({"detail": "Pass investigation or evidence."})


class StackView(APIView):
    """Stack counting: group one dataset by one field (most common or rarest first), honouring explorer filters."""

    @extend_schema(parameters=[OpenApiParameter("dataset", str), OpenApiParameter("field", str),
                               OpenApiParameter("order", str, enum=["common", "rare"])], responses={200: dict})
    def get(self, request):
        dataset, field = request.query_params.get("dataset", ""), request.query_params.get("field", "")
        if dataset not in hunting.MODELS or field not in hunting.STACK_FIELDS[dataset]:
            raise ValidationError({"detail": "Unknown dataset or field.",
                                   "fields": sorted(hunting.STACK_FIELDS.get(dataset, []))})
        _scope(request)
        model = hunting.MODELS[dataset]
        fs = FILTERSETS[dataset](request.query_params, queryset=model.objects.visible_to(request.user),
                                 request=request)
        if not fs.is_valid():
            raise ValidationError(fs.errors)
        qs = fs.qs.order_by()
        limit = min(max(int(request.query_params.get("limit", 50) or 50), 1), 200)
        rare = request.query_params.get("order") == "rare"
        has_src = "src_ip" in {f.name for f in model._meta.fields} and field != "src_ip"
        agg = {"count": Count("id"), "first": Min("ts"), "last": Max("ts")}
        if has_src:
            agg["hosts"] = Count("src_ip", distinct=True)
        rows = qs.values(field).annotate(**agg).order_by("count" if rare else "-count", field)[:limit]
        return Response({
            "dataset": dataset, "field": field, "order": "rare" if rare else "common",
            "records": qs.count(), "distinct": qs.values(field).distinct().count(),
            "rows": [{"value": r[field], "count": r["count"], "hosts": r.get("hosts"), "first": r["first"],
                      "last": r["last"]} for r in rows],
        })


class HuntLibraryView(APIView):
    @extend_schema(responses={200: dict})
    def get(self, request):
        return Response({"hunts": hunting.LIBRARY,
                         "fields": {k: sorted(v) for k, v in hunting.STACK_FIELDS.items()}})


class IsOwnerOrReadOnly(permissions.BasePermission):
    def has_object_permission(self, request, view, obj):
        return request.method in permissions.SAFE_METHODS or obj.owner_id == request.user.id or \
            request.user.is_platform_admin


class SavedHuntViewSet(viewsets.ModelViewSet):
    serializer_class = serializers.SavedHuntSerializer
    permission_classes = [permissions.IsAuthenticated, IsOwnerOrReadOnly]
    search_fields = ["name", "description"]

    def get_queryset(self):
        return SavedHunt.objects.filter(Q(owner=self.request.user) | Q(shared=True)).select_related("owner")

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)


class GraphView(APIView):
    """Host communication graph for an investigation or one capture (top edges by connection count)."""

    @extend_schema(parameters=[OpenApiParameter("investigation", OpenApiTypes.UUID),
                               OpenApiParameter("evidence", OpenApiTypes.UUID),
                               OpenApiParameter("limit", int)], responses={200: dict})
    def get(self, request):
        inv, ev = _scope(request)
        limit = min(max(int(request.query_params.get("limit", 150) or 150), 10), 500)
        evidence = [ev] if ev else list(inv.evidence.filter(analysis_jobs__status=JobStatus.SUCCEEDED).distinct())
        return Response(graph_module.build(evidence, limit=limit, investigation=inv))


class HistogramView(APIView):
    """Connections and bytes per time bucket (for timelines). Bucket width adapts to the span."""

    NICE = [1, 5, 10, 30, 60, 300, 600, 900, 1800, 3600, 7200, 21600, 43200, 86400]

    @extend_schema(parameters=[OpenApiParameter("investigation", OpenApiTypes.UUID),
                               OpenApiParameter("evidence", OpenApiTypes.UUID),
                               OpenApiParameter("buckets", int)], responses={200: dict})
    def get(self, request):
        inv, ev = _scope(request)
        scope = {"evidence_id": ev.pk} if ev else {"investigation_id": inv.pk}
        span = Connection.objects.filter(**scope).aggregate(first=Min("ts"), last=Max("ts"))
        if not span["first"]:
            return Response({"bucket_seconds": None, "buckets": []})
        wanted = min(max(int(request.query_params.get("buckets", 60) or 60), 10), 500)
        seconds = max((span["last"] - span["first"]).total_seconds(), 1)
        width = next((n for n in self.NICE if seconds / n <= wanted), 86400 * max(1, int(seconds / 86400 / wanted)))
        origin = span["first"].replace(minute=0, second=0, microsecond=0)
        col = "evidence_id" if ev else "investigation_id"
        sql = (f"SELECT date_bin(%s::interval, ts, %s) b, count(*), "  # noqa: S608 - fixed identifiers
               f"sum(coalesce(orig_bytes, 0) + coalesce(resp_bytes, 0)) "
               f"FROM {Connection._meta.db_table} WHERE {col} = %s GROUP BY b ORDER BY b")
        with db_connection.cursor() as cur:
            cur.execute(sql, [dt.timedelta(seconds=width), origin, str(ev.pk if ev else inv.pk)])
            rows = cur.fetchall()
        return Response({"bucket_seconds": width, "first": span["first"], "last": span["last"],
                         "buckets": [{"t": b, "connections": n, "bytes": int(by or 0)} for b, n, by in rows]})


class PacketViewSerializer(drf.ModelSerializer):
    class Meta:
        model = PacketView
        fields = ["id", "evidence", "kind", "uid", "proto", "src_ip", "src_port", "dst_ip", "dst_port", "start_ts",
                  "end_ts", "frame", "status", "error", "result", "created_at", "finished_at"]
        read_only_fields = fields


class PacketViewRequest(drf.Serializer):
    evidence = drf.UUIDField()
    uid = drf.CharField(max_length=32)
    kind = drf.ChoiceField(choices=PacketViewKind.choices)
    frame = drf.IntegerField(required=False, min_value=1)


class PacketViewViewSet(mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """Packets, reassembled streams and single-frame dissection, read on demand from the original capture.

    POST returns 200 with a cached result, or 202 with a queued request to poll.
    """

    throttle_classes = [JobCreateThrottle]
    throttle_scope = "packet_views"

    serializer_class = PacketViewSerializer

    def get_queryset(self):
        return PacketView.objects.filter(evidence__in=Evidence.objects.visible_to(self.request.user).values("pk"))

    @extend_schema(request=PacketViewRequest, responses={200: PacketViewSerializer, 202: PacketViewSerializer})
    def create(self, request):
        from apps.analysis.packets import queue_packet_view

        ser = PacketViewRequest(data=request.data)
        ser.is_valid(raise_exception=True)
        d = ser.validated_data
        if d["kind"] == PacketViewKind.FRAME and not d.get("frame"):
            raise ValidationError({"frame": "Pick a frame number from the packet list."})
        try:
            ev = Evidence.objects.visible_to(request.user).select_related("investigation").get(pk=d["evidence"])
        except Evidence.DoesNotExist:
            raise NotFound("Evidence not found.") from None
        conn = Connection.objects.filter(evidence=ev, uid=d["uid"]).order_by("ts").first()
        if conn is None:
            raise NotFound("No connection with that uid in this evidence.")
        if ev.integrity_status != "verified":
            raise ValidationError({"detail": "This capture failed its last integrity check; packets are not served."})
        with transaction.atomic():
            pv, cached = queue_packet_view(ev, conn, d["kind"], d.get("frame"), actor=request.user)
            record_event(actions.PACKETS_VIEWED, actor=request.user, request=request, target=ev,
                         investigation=ev.investigation,
                         details={"kind": d["kind"], "uid": conn.uid, "frame": d.get("frame"), "cached": cached})
        return Response(PacketViewSerializer(pv).data, status=status.HTTP_200_OK if cached else
                        status.HTTP_202_ACCEPTED)
