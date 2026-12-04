from django.core.exceptions import PermissionDenied as DjangoPermissionDenied
from django.db.models import Count
from django.shortcuts import get_object_or_404
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.decorators import action
from rest_framework.exceptions import PermissionDenied, ValidationError
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.models import User
from apps.audit.models import AuditEvent
from apps.audit.serializers import AuditEventSerializer

from . import services, workflow
from .models import Investigation
from .permissions import InvestigationAccess
from .serializers import (
    AddMemberSerializer,
    InvestigationDetailSerializer,
    InvestigationListSerializer,
    InvestigationWriteSerializer,
    MemberSerializer,
    NoteSerializer,
    NoteUpdateSerializer,
    NoteWriteSerializer,
    StatusTransitionSerializer,
    TransitionSerializer,
)


def _call(fn, *args, **kwargs):
    """Translate domain errors from services into API errors."""
    try:
        return fn(*args, **kwargs)
    except DjangoPermissionDenied as exc:
        raise PermissionDenied(str(exc)) from exc
    except (workflow.TransitionError, ValueError) as exc:
        raise ValidationError({"detail": str(exc)}) from exc


class InvestigationViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
    mixins.UpdateModelMixin, viewsets.GenericViewSet,
):
    """Investigations visible to the caller. There is no delete: close an investigation instead."""

    permission_classes = [IsAuthenticated, InvestigationAccess]
    filterset_fields = ["status", "priority", "lead"]
    search_fields = ["case_number", "title", "summary"]
    ordering_fields = ["created_at", "updated_at", "priority", "status", "case_number"]
    http_method_names = ["get", "post", "patch", "delete", "head", "options"]

    def get_queryset(self):
        qs = (Investigation.objects.visible_to(self.request.user)
              .select_related("lead", "created_by").order_by("-created_at"))
        if self.action == "list":
            qs = qs.annotate(member_count=Count("memberships", distinct=True))
        return qs

    def get_serializer_class(self):
        if self.action == "list":
            return InvestigationListSerializer
        if self.action in ("create", "partial_update"):
            return InvestigationWriteSerializer
        return InvestigationDetailSerializer

    def _detail(self, investigation, code=status.HTTP_200_OK):
        return Response(InvestigationDetailSerializer(investigation, context={"request": self.request}).data,
                        status=code)

    @extend_schema(request=InvestigationWriteSerializer, responses={201: InvestigationDetailSerializer})
    def create(self, request, *args, **kwargs):
        serializer = InvestigationWriteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        investigation = _call(services.create_investigation, actor=request.user, request=request,
                              **serializer.validated_data)
        return self._detail(investigation, status.HTTP_201_CREATED)

    @extend_schema(request=InvestigationWriteSerializer, responses={200: InvestigationDetailSerializer})
    def partial_update(self, request, *args, **kwargs):
        investigation = self.get_object()
        serializer = InvestigationWriteSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        investigation = _call(services.update_investigation, investigation, actor=request.user, request=request,
                              **serializer.validated_data)
        return self._detail(investigation)

    @extend_schema(request=TransitionSerializer, responses={200: InvestigationDetailSerializer})
    @action(detail=True, methods=["post"])
    def transition(self, request, pk=None):
        investigation = self.get_object()
        serializer = TransitionSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        investigation = _call(services.change_status, investigation, actor=request.user, request=request,
                              **serializer.validated_data)
        return self._detail(investigation)

    @extend_schema(responses={200: StatusTransitionSerializer(many=True)})
    @action(detail=True, methods=["get"])
    def transitions(self, request, pk=None):
        investigation = self.get_object()
        qs = investigation.transitions.select_related("actor")
        return Response(StatusTransitionSerializer(qs, many=True).data)

    @extend_schema(methods=["get"], responses={200: MemberSerializer(many=True)})
    @extend_schema(methods=["post"], request=AddMemberSerializer, responses={201: MemberSerializer})
    @action(detail=True, methods=["get", "post"])
    def members(self, request, pk=None):
        investigation = self.get_object()
        if request.method == "GET":
            qs = investigation.memberships.select_related("user", "added_by")
            return Response(MemberSerializer(qs, many=True).data)
        serializer = AddMemberSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        member = _call(services.add_member, investigation, actor=request.user, request=request,
                       user=serializer.validated_data["user"])
        return Response(MemberSerializer(member).data, status=status.HTTP_201_CREATED)

    @extend_schema(request=None, responses={204: None})
    @action(detail=True, methods=["delete"], url_path=r"members/(?P<user_id>\d+)")
    def remove_member(self, request, pk=None, user_id=None):
        investigation = self.get_object()
        user = get_object_or_404(User, pk=user_id)
        _call(services.remove_member, investigation, actor=request.user, request=request, user=user)
        return Response(status=status.HTTP_204_NO_CONTENT)

    @extend_schema(responses={200: AuditEventSerializer(many=True)})
    @action(detail=True, methods=["get"])
    def activity(self, request, pk=None):
        investigation = self.get_object()
        page = self.paginate_queryset(AuditEvent.objects.filter(investigation=investigation))
        return self.get_paginated_response(AuditEventSerializer(page, many=True).data)

    @extend_schema(methods=["get"], responses={200: NoteSerializer(many=True)})
    @extend_schema(methods=["post"], request=NoteWriteSerializer, responses={201: NoteSerializer})
    @action(detail=True, methods=["get", "post"])
    def notes(self, request, pk=None):
        investigation = self.get_object()
        ctx = {"request": request}
        if request.method == "GET":
            qs = investigation.notes.select_related("author", "evidence", "investigation")
            return Response(NoteSerializer(qs, many=True, context=ctx).data)
        serializer = NoteWriteSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        evidence = None
        if serializer.validated_data.get("evidence"):
            evidence = get_object_or_404(investigation.evidence, pk=serializer.validated_data["evidence"])
        note = _call(services.add_note, investigation, actor=request.user, request=request,
                     body=serializer.validated_data["body"], evidence=evidence,
                     pinned=serializer.validated_data["pinned"])
        return Response(NoteSerializer(note, context=ctx).data, status=status.HTTP_201_CREATED)

    @extend_schema(request=NoteUpdateSerializer, responses={200: NoteSerializer})
    @action(detail=True, methods=["patch"], url_path=r"notes/(?P<note_id>\d+)")
    def update_note(self, request, pk=None, note_id=None):
        investigation = self.get_object()
        note = get_object_or_404(investigation.notes, pk=note_id)
        serializer = NoteUpdateSerializer(data=request.data, partial=True)
        serializer.is_valid(raise_exception=True)
        note = _call(services.update_note, note, actor=request.user, request=request, **serializer.validated_data)
        return Response(NoteSerializer(note, context={"request": request}).data)

    @extend_schema(responses={200: dict})
    @action(detail=False, methods=["get"])
    def workflow(self, request):
        return Response(workflow.as_dict())


class DashboardSummaryView(APIView):
    """Counts and recent activity across investigations the caller can see."""

    @extend_schema(responses={200: dict})
    def get(self, request):
        # visible_to() joins memberships, so aggregate over distinct ids: one row per case.
        visible = Investigation.objects.filter(pk__in=Investigation.objects.visible_to(request.user).values("pk"))
        by_status = {s: 0 for s, _ in workflow.STATUS_CHOICES}
        by_status.update(dict(visible.values_list("status").annotate(n=Count("id")).order_by()))
        open_statuses = [workflow.OPEN, workflow.INVESTIGATING, workflow.ESCALATED, workflow.CONTAINED]
        by_priority = dict(
            visible.filter(status__in=open_statuses).values_list("priority").annotate(n=Count("id")).order_by()
        )
        recent = AuditEvent.objects.filter(investigation__in=visible.values("id")).select_related("investigation")[:15]
        return Response({
            "investigations": {
                "total": sum(by_status.values()),
                "active": sum(by_status[s] for s in open_statuses),
                "by_status": by_status,
                "active_by_priority": by_priority,
            },
            "recent_activity": [
                {**AuditEventSerializer(e).data, "case_number": e.investigation.case_number} for e in recent
            ],
        })
