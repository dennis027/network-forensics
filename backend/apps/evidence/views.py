import io

from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.core.exceptions import ValidationError as DjangoValidationError
from django.http import FileResponse
from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter, extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import APIException, NotFound, PermissionDenied, ValidationError
from rest_framework.parsers import BaseParser
from rest_framework.permissions import SAFE_METHODS, BasePermission
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.analysis import services as analysis_services
from apps.analysis.serializers import AnalysisJobSerializer
from apps.investigations.models import Investigation

from . import services, storage, tasks
from .models import Evidence, IntegrityStatus
from .serializers import (
    CustodyEventSerializer,
    EvidenceMetadataSerializer,
    EvidenceSerializer,
    UploadParamsSerializer,
)


class RawStreamParser(BaseParser):
    """Accepts a raw request body without reading it; the view streams it from ``request.stream``.

    Keeping the body unread until after authentication and permission checks means an
    anonymous or unauthorised client cannot make the server spool a large file.
    """

    media_type = "application/octet-stream"

    def parse(self, stream, media_type=None, parser_context=None):
        return {}


class UploadFailed(APIException):
    status_code = 400
    default_code = "upload_rejected"


class EvidenceAccess(BasePermission):
    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return obj.investigation.is_participant(request.user)
        return obj.investigation.can_edit(request.user)


def _visible_investigation(request, investigation_id) -> Investigation:
    try:
        return Investigation.objects.visible_to(request.user).get(pk=investigation_id)
    except (Investigation.DoesNotExist, ValueError, DjangoValidationError):
        raise NotFound("Investigation not found.") from None


class InvestigationEvidenceView(APIView):
    """List evidence for one investigation, or upload a capture file into it."""

    parser_classes = [RawStreamParser]

    @extend_schema(responses={200: EvidenceSerializer(many=True)})
    def get(self, request, investigation_id):
        investigation = _visible_investigation(request, investigation_id)
        qs = investigation.evidence.select_related("uploaded_by", "investigation")
        return Response(EvidenceSerializer(qs, many=True).data)

    @extend_schema(
        request={"application/octet-stream": OpenApiTypes.BINARY},
        parameters=[
            OpenApiParameter("filename", str, required=True, description="Original filename (display only)."),
            OpenApiParameter("description", str),
            OpenApiParameter("source", str),
            OpenApiParameter("acquired_at", OpenApiTypes.DATETIME),
        ],
        responses={201: EvidenceSerializer},
        description="Stream a PCAP/PCAPNG file as the raw request body (Content-Type: application/octet-stream).",
    )
    def post(self, request, investigation_id):
        investigation = _visible_investigation(request, investigation_id)
        if not investigation.can_edit(request.user):
            raise PermissionDenied("You cannot add evidence to this investigation.")
        params = UploadParamsSerializer(data=request.query_params)
        params.is_valid(raise_exception=True)
        data = params.validated_data
        declared = request.META.get("CONTENT_LENGTH")
        try:
            declared_length = int(declared) if declared else None
        except ValueError:
            raise ValidationError({"detail": "Invalid Content-Length."}) from None
        try:
            evidence = services.ingest_upload(
                investigation, actor=request.user, request=request, stream=request.stream or io.BytesIO(),
                filename=data["filename"], declared_length=declared_length,
                description=data.get("description", ""), source=data.get("source", ""),
                acquired_at=data.get("acquired_at"),
            )
        except storage.UploadRejected as exc:
            err = UploadFailed(str(exc))
            err.status_code = exc.status
            raise err from exc
        except services.DuplicateEvidence as exc:
            err = UploadFailed(str(exc))
            err.status_code = status.HTTP_409_CONFLICT
            err.default_code = "duplicate_evidence"
            raise err from exc
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc)) from exc
        except ValueError as exc:
            raise ValidationError({"detail": str(exc)}) from exc
        return Response(EvidenceSerializer(evidence).data, status=status.HTTP_201_CREATED)


class EvidenceViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin, viewsets.GenericViewSet):
    """Evidence across every investigation the caller can see. Evidence cannot be deleted."""

    serializer_class = EvidenceSerializer
    permission_classes = [EvidenceAccess]
    filterset_fields = ["investigation", "file_format", "integrity_status"]
    search_fields = ["display_name", "sha256", "md5", "sha1", "description", "investigation__case_number"]
    ordering_fields = ["uploaded_at", "size_bytes", "display_name"]
    http_method_names = ["get", "post", "patch", "head", "options"]

    def get_queryset(self):
        return (Evidence.objects.visible_to(self.request.user)
                .select_related("uploaded_by", "investigation")
                .order_by("-uploaded_at"))

    @extend_schema(request=EvidenceMetadataSerializer, responses={200: EvidenceSerializer})
    def partial_update(self, request, pk=None):
        evidence = self.get_object()
        serializer = EvidenceMetadataSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        try:
            evidence = services.update_metadata(evidence, actor=request.user, request=request,
                                                **serializer.validated_data)
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc)) from exc
        return Response(EvidenceSerializer(evidence).data)

    @extend_schema(responses={200: CustodyEventSerializer(many=True)})
    @action(detail=True, methods=["get"])
    def custody(self, request, pk=None):
        evidence = self.get_object()
        return Response(CustodyEventSerializer(evidence.custody_events.all(), many=True).data)

    @extend_schema(request=None, responses={202: dict})
    @action(detail=True, methods=["post"])
    def verify(self, request, pk=None):
        evidence = self.get_object()
        tasks.verify_integrity.delay(str(evidence.pk), request.user.pk)
        return Response({"status": "queued"}, status=status.HTTP_202_ACCEPTED)

    @extend_schema(responses={(200, "application/octet-stream"): OpenApiTypes.BINARY})
    @action(detail=True, methods=["get"])
    def download(self, request, pk=None):
        evidence = self.get_object()
        path = evidence.absolute_path
        if not path.exists() or evidence.integrity_status == IntegrityStatus.MISSING:
            raise NotFound("Evidence file is missing from the store.")
        services.record_export(evidence, actor=request.user, request=request)
        response = FileResponse(open(path, "rb"), as_attachment=True, filename=evidence.display_name,  # noqa: SIM115
                                content_type="application/octet-stream")
        response["X-Evidence-SHA256"] = evidence.sha256
        return response


    @extend_schema(request=None, responses={202: AnalysisJobSerializer})
    @action(detail=True, methods=["post"])
    def analyse(self, request, pk=None):
        """Queue (re-)analysis of this evidence with the current pipeline."""
        evidence = self.get_object()
        if evidence.investigation.status == "closed":
            raise ValidationError({"detail": "Reopen the investigation before re-running analysis."})
        try:
            job = analysis_services.queue_analysis(evidence, actor=request.user, request=request, force=True)
        except analysis_services.AnalysisInProgress as exc:
            err = UploadFailed(str(exc))
            err.status_code = status.HTTP_409_CONFLICT
            err.default_code = "analysis_in_progress"
            raise err from exc
        except DjangoPermissionDenied as exc:
            raise PermissionDenied(str(exc)) from exc
        return Response(AnalysisJobSerializer(job).data, status=status.HTTP_202_ACCEPTED)

    @extend_schema(responses={200: AnalysisJobSerializer(many=True)})
    @action(detail=True, methods=["get"], url_path="analysis")
    def analysis_jobs(self, request, pk=None):
        """Every analysis run for this evidence, newest first, with per-run statistics."""
        evidence = self.get_object()
        jobs = evidence.analysis_jobs.select_related("requested_by")
        return Response(AnalysisJobSerializer(jobs, many=True).data)
