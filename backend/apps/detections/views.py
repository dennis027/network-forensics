import django_filters as filters
from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db.models import Count, Q
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import NotFound, PermissionDenied, ValidationError
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.core.throttling import JobCreateThrottle
from apps.investigations.models import Investigation
from apps.telemetry.filters import ip_q

from . import services
from .models import Detection, RuleConfig, Suppression
from .rules import REGISTRY
from .serializers import (
    DetectionSerializer,
    RuleUpdateSerializer,
    SuppressionSerializer,
    SuppressionWriteSerializer,
    TriageSerializer,
)


def _translate(exc):
    if isinstance(exc, DjangoPermissionDenied):
        return PermissionDenied(str(exc))
    if isinstance(exc, DjangoValidationError):
        return ValidationError({"detail": exc.messages[0] if exc.messages else str(exc)})
    return exc


def _investigation(request, pk) -> Investigation:
    try:
        return Investigation.objects.visible_to(request.user).get(pk=pk)
    except (Investigation.DoesNotExist, ValueError, DjangoValidationError):
        raise NotFound("Investigation not found.") from None


class DetectionFilter(filters.FilterSet):
    investigation = filters.UUIDFilter()
    evidence = filters.UUIDFilter()
    severity = filters.MultipleChoiceFilter(choices=[(s, s) for s in ("info", "low", "medium", "high", "critical")])
    status = filters.MultipleChoiceFilter(choices=[(s, s) for s in ("open", "investigating", "true_positive",
                                                                     "benign", "false_positive")])
    rule_id = filters.CharFilter()
    source = filters.CharFilter()
    technique = filters.CharFilter(method="filter_technique")
    ip = filters.CharFilter(method="filter_ip")
    suppressed = filters.BooleanFilter()
    since = filters.IsoDateTimeFilter(field_name="first_seen", lookup_expr="gte")

    class Meta:
        model = Detection
        fields = []

    def filter_technique(self, qs, name, value):
        return qs.filter(techniques__contains=[value.strip()])

    def filter_ip(self, qs, name, value):
        return qs.filter(ip_q("src_ip", value) | ip_q("dst_ip", value))


class DetectionViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """Detections in investigations the caller can see. Suppressed ones are hidden unless ``suppressed`` is set."""

    serializer_class = DetectionSerializer
    filterset_class = DetectionFilter
    search_fields = ["title", "explanation", "rule_id", "verdict_note"]
    ordering_fields = ["severity_rank", "first_seen", "confidence", "event_count", "updated_at"]
    ordering = ["-severity_rank", "-first_seen"]

    def get_queryset(self):
        qs = (Detection.objects.visible_to(self.request.user)
              .select_related("investigation", "evidence", "triaged_by", "suppression__created_by"))
        if self.action == "list" and "suppressed" not in self.request.query_params:
            qs = qs.filter(suppressed=False)
        return qs

    @extend_schema(request=TriageSerializer, responses={200: DetectionSerializer})
    def partial_update(self, request, pk=None):
        det = self.get_object()
        ser = TriageSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        try:
            det = services.triage(det, actor=request.user, request=request, **ser.validated_data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(DetectionSerializer(det).data)

    @extend_schema(responses={200: dict})
    @action(detail=False, methods=["get"])
    def summary(self, request):
        base = self.filter_queryset(self.get_queryset())
        qs = base.filter(suppressed=False)
        by = lambda field: dict(qs.values_list(field).annotate(n=Count("id")).order_by())  # noqa: E731
        return Response({
            "total": qs.count(),
            "by_severity": by("severity"),
            "by_status": by("status"),
            "by_rule": by("rule_id"),
            "open_high": qs.filter(status__in=["open", "investigating"], severity__in=["high", "critical"]).count(),
            "suppressed": base.filter(suppressed=True).count(),
        })

    http_method_names = ["get", "patch", "head", "options"]


class InvestigationDetectionRunView(APIView):
    """Re-run detection rules over every analysed capture in an investigation."""

    throttle_classes = [JobCreateThrottle]
    throttle_scope = "detection_runs"

    @extend_schema(request=None, responses={202: dict})
    def post(self, request, investigation_id):
        inv = _investigation(request, investigation_id)
        only = request.data.get("rules") if isinstance(request.data, dict) else None
        if only is not None and (not isinstance(only, list) or any(r not in REGISTRY for r in only)):
            raise ValidationError({"rules": "Unknown rule id."})
        try:
            queued = services.queue_investigation_run(inv, actor=request.user, request=request, only=only)
        except DjangoPermissionDenied as exc:
            raise _translate(exc) from exc
        return Response({"queued": queued}, status=status.HTTP_202_ACCEPTED)


class RuleListView(APIView):
    @extend_schema(responses={200: dict})
    def get(self, request):
        configs = {c.rule_id: c for c in RuleConfig.objects.select_related("updated_by")}
        counts = dict(Detection.objects.visible_to(request.user).filter(suppressed=False)
                      .values_list("rule_id").annotate(n=Count("id")).order_by())
        return Response([{**services.rule_info(cls, configs.get(rid)), "detections": counts.get(rid, 0)}
                         for rid, cls in REGISTRY.items()])


class RuleDetailView(APIView):
    @extend_schema(request=RuleUpdateSerializer, responses={200: dict})
    def patch(self, request, rule_id):
        ser = RuleUpdateSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        try:
            cfg = services.update_rule(rule_id, actor=request.user, request=request, **ser.validated_data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(services.rule_info(REGISTRY[rule_id], cfg))


class SuppressionViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
                         viewsets.GenericViewSet):
    """Allowlist and suppression entries. DELETE revokes (entries are kept for the record)."""

    serializer_class = SuppressionSerializer
    filterset_fields = ["investigation", "rule_id"]
    search_fields = ["ip", "domain", "reason", "rule_id"]
    http_method_names = ["get", "post", "delete", "head", "options"]

    def get_queryset(self):
        qs = (Suppression.objects.visible_to(self.request.user)
              .select_related("created_by", "revoked_by", "investigation")
              .annotate(hidden_detections=Count("detections", filter=Q(detections__suppressed=True))))
        active = self.request.query_params.get("active")
        if active == "true":
            qs = qs.filter(pk__in=Suppression.objects.active().values("pk"))
        elif active == "false":
            qs = qs.exclude(pk__in=Suppression.objects.active().values("pk"))
        if self.request.query_params.get("scope") == "global":
            qs = qs.filter(investigation__isnull=True)
        return qs

    @extend_schema(request=SuppressionWriteSerializer, responses={201: SuppressionSerializer})
    def create(self, request):
        ser = SuppressionWriteSerializer(data=request.data)
        ser.is_valid(raise_exception=True)
        data = dict(ser.validated_data)
        inv_id = data.pop("investigation", None)
        inv = _investigation(request, inv_id) if inv_id else None
        try:
            sup = services.create_suppression(actor=request.user, request=request, investigation=inv, **data)
        except (DjangoPermissionDenied, DjangoValidationError) as exc:
            raise _translate(exc) from exc
        return Response(SuppressionSerializer(self.get_queryset().get(pk=sup.pk)).data,
                        status=status.HTTP_201_CREATED)

    def destroy(self, request, pk=None):
        sup = self.get_object()
        try:
            services.revoke_suppression(sup, actor=request.user, request=request)
        except DjangoPermissionDenied as exc:
            raise _translate(exc) from exc
        return Response(status=status.HTTP_204_NO_CONTENT)
