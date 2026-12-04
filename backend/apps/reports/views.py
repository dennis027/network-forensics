import re

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.http import HttpResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.audit import actions
from apps.audit.services import record_event
from apps.detections.views import _investigation, _translate

from . import render, services, timeline
from .models import Report
from .serializers import ReportCreateSerializer, ReportSerializer, ReportUpdateSerializer

FORMATS = {
    "pdf": ("application/pdf", render.to_pdf),
    "json": ("application/json", render.to_json),
    "csv": ("text/csv; charset=utf-8", render.to_csv),
}


class ReportViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    serializer_class = ReportSerializer
    filterset_fields = ["investigation", "status"]
    search_fields = ["title", "investigation__case_number", "investigation__title"]
    ordering_fields = ["updated_at", "created_at", "title"]
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        return Report.objects.visible_to(self.request.user).select_related("investigation", "created_by",
                                                                            "finalized_by")

    @extend_schema(request=ReportCreateSerializer, responses={201: ReportSerializer})
    def create(self, request):
        ser = ReportCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = dict(ser.validated_data)
        inv = _investigation(request, data.pop("investigation"))
        try:
            report = services.create_report(inv, actor=request.user, request=request, **data)
        except DjangoPermissionDenied as exc:
            raise _translate(exc) from exc
        return Response(ReportSerializer(report).data, status=status.HTTP_201_CREATED)

    @extend_schema(request=ReportUpdateSerializer, responses={200: ReportSerializer})
    def partial_update(self, request, pk=None):
        report = self.get_object()
        ser = ReportUpdateSerializer(data=request.data, partial=True)
        ser.is_valid(raise_exception=True)
        try:
            report = services.update_report(report, actor=request.user, request=request, **ser.validated_data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(ReportSerializer(report).data)

    @extend_schema(request=None, responses={200: ReportSerializer})
    @action(detail=True, methods=["post"])
    def finalize(self, request, pk=None):
        report = self.get_object()
        try:
            report = services.finalize_report(report, actor=request.user, request=request)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(ReportSerializer(report).data)

    @extend_schema(responses={200: dict})
    @action(detail=True, methods=["get"])
    def preview(self, request, pk=None):
        """The report content as JSON: live for drafts, frozen for final reports."""
        return Response(services.snapshot_for(self.get_object(), actor=request.user))

    # "type", not "format": DRF reserves ?format= for its own content negotiation.
    @extend_schema(parameters=[OpenApiParameter("type", str, enum=list(FORMATS))],
                   responses={(200, "application/octet-stream"): OpenApiTypes.BINARY})
    @action(detail=True, methods=["get"])
    def export(self, request, pk=None):
        fmt = request.query_params.get("type", "pdf")
        if fmt not in FORMATS:
            raise ValidationError({"type": f"Choose one of {', '.join(FORMATS)}."})
        report = self.get_object()
        snap = services.snapshot_for(report, actor=request.user)
        content_type, fn = FORMATS[fmt]
        data = fn(snap)
        record_event(actions.REPORT_EXPORTED, actor=request.user, request=request, target=report,
                     investigation=report.investigation,
                     details={"format": fmt, "status": report.status, "sha256": snap["integrity"]["sha256"]})
        slug = re.sub(r"[^A-Za-z0-9._-]+", "-", f"{report.investigation.case_number}-{report.title}")[:80]
        resp = HttpResponse(data, content_type=content_type)
        resp["Content-Disposition"] = f'attachment; filename="{slug}.{fmt}"'
        resp["X-Report-SHA256"] = snap["integrity"]["sha256"]
        return resp


class TimelineView(APIView):
    @extend_schema(parameters=[OpenApiParameter("lane", str, enum=["network", "case"])], responses={200: dict})
    def get(self, request, investigation_id):
        inv = _investigation(request, investigation_id)
        lane = request.query_params.get("lane")
        lanes = (lane,) if lane in ("network", "case") else ("network", "case")
        events = timeline.build(inv, lanes=lanes)
        return Response({"investigation": str(inv.pk), "events": events})
