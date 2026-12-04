import csv
import io

from django.conf import settings
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db.models import Count, Max, Q
from django.http import HttpResponse
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.throttling import JobCreateThrottle
from apps.detections.views import _investigation, _translate
from apps.investigations.models import Investigation

from . import enrichment, services
from .models import Enrichment, Indicator, Sighting
from .serializers import (
    EnrichmentSerializer,
    EnrichRequestSerializer,
    ImportSerializer,
    IndicatorCreateSerializer,
    IndicatorSerializer,
    IndicatorUpdateSerializer,
    SightingSerializer,
)


class IndicatorViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """The indicator library: global entries plus those of investigations the caller can see."""

    serializer_class = IndicatorSerializer
    filterset_fields = ["type", "severity", "active", "investigation"]
    search_fields = ["value", "description", "source", "tags"]
    ordering_fields = ["created_at", "value", "severity", "last_seen", "sighting_count"]
    ordering = ["-created_at"]
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        visible = Investigation.objects.visible_to(self.request.user).values("id")
        qs = (Indicator.objects.visible_to(self.request.user).select_related("created_by", "investigation")
              .annotate(sighting_count=Count("sightings", filter=Q(sightings__investigation__in=visible)),
                        last_seen=Max("sightings__last_seen", filter=Q(sightings__investigation__in=visible))))
        if self.request.query_params.get("scope") == "global":
            qs = qs.filter(investigation__isnull=True)
        if self.request.query_params.get("seen") == "true":
            qs = qs.filter(sighting_count__gt=0)
        return qs

    @extend_schema(request=IndicatorCreateSerializer, responses={201: IndicatorSerializer})
    def create(self, request):
        ser = IndicatorCreateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = dict(ser.validated_data)
        inv_id = data.pop("investigation", None)
        inv = _investigation(request, inv_id) if inv_id else None
        try:
            ind = services.create_indicator(actor=request.user, request=request, investigation=inv, **data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(IndicatorSerializer(self.get_queryset().get(pk=ind.pk)).data, status=status.HTTP_201_CREATED)

    @extend_schema(request=IndicatorUpdateSerializer, responses={200: IndicatorSerializer})
    def partial_update(self, request, pk=None):
        ind = self.get_object()
        ser = IndicatorUpdateSerializer(data=request.data, partial=True)
        ser.is_valid(raise_exception=True)
        try:
            services.update_indicator(ind, actor=request.user, request=request, **ser.validated_data)
        except DjangoPermissionDenied as exc:
            raise _translate(exc) from exc
        return Response(IndicatorSerializer(self.get_queryset().get(pk=ind.pk)).data)

    @extend_schema(request=ImportSerializer, responses={200: dict})
    @action(detail=False, methods=["post"], url_path="import")
    def import_(self, request):
        """Bulk import: one ``value[,description]`` per line; IPs, CIDRs, domains, URLs and hashes, defanged or not."""
        ser = ImportSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = dict(ser.validated_data)
        inv_id = data.pop("investigation", None)
        inv = _investigation(request, inv_id) if inv_id else None
        try:
            result = services.import_indicators(actor=request.user, request=request, investigation=inv, **data)
        except DjangoPermissionDenied as exc:
            raise _translate(exc) from exc
        return Response(result)

    @extend_schema(responses={200: SightingSerializer(many=True)})
    @action(detail=True, methods=["get"])
    def sightings(self, request, pk=None):
        ind = self.get_object()
        visible = Investigation.objects.visible_to(request.user).values("id")
        rows = Sighting.objects.filter(indicator=ind, investigation__in=visible).select_related("investigation",
                                                                                              "evidence")
        return Response(SightingSerializer(rows, many=True).data)

    @action(detail=False, methods=["get"])
    def export(self, request):
        """CSV of the (filtered) library, for sharing with other teams or tools."""
        qs = self.filter_queryset(self.get_queryset())[:50_000]
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["type", "value", "severity", "confidence", "source", "description", "tags", "scope",
                    "sightings", "last_seen"])
        for i in qs:
            w.writerow([i.type, i.value, i.severity, i.confidence, i.source, _safe(i.description), ";".join(i.tags),
                        i.investigation.case_number if i.investigation else "global", i.sighting_count,
                        i.last_seen.isoformat() if i.last_seen else ""])
        resp = HttpResponse(buf.getvalue(), content_type="text/csv; charset=utf-8")
        resp["Content-Disposition"] = 'attachment; filename="tracehound-indicators.csv"'
        return resp


def _safe(text: str) -> str:
    """Neutralise spreadsheet formula injection in exported text."""
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


class EnrichView(APIView):
    throttle_classes = [JobCreateThrottle]
    throttle_scope = "enrichment"

    @extend_schema(responses={200: dict})
    def get(self, request):
        return Response({"provider": enrichment.PROVIDER, "configured": enrichment.configured(),
                         "proxy": bool(settings.ENRICHMENT_PROXY)})

    @extend_schema(request=EnrichRequestSerializer, responses={202: EnrichmentSerializer})
    def post(self, request):
        ser = EnrichRequestSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        try:
            row = services.request_enrichment(actor=request.user, request=request, **ser.validated_data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        code = status.HTTP_200_OK if row.status == "ok" else status.HTTP_202_ACCEPTED
        return Response(EnrichmentSerializer(row).data, status=code)


class EnrichmentDetailView(APIView):
    @extend_schema(responses={200: EnrichmentSerializer})
    def get(self, request, pk):
        row = Enrichment.objects.filter(pk=pk).first()
        if row is None:
            from rest_framework.exceptions import NotFound

            raise NotFound("Enrichment not found.")
        return Response(EnrichmentSerializer(row).data)
