from drf_spectacular.utils import extend_schema
from rest_framework import mixins, viewsets
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.accounts.permissions import IsPlatformAdmin

from .models import AuditEvent
from .serializers import AuditEventSerializer
from .services import verify_chain


class AuditEventViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """Global audit log (administrators). Per-investigation history lives on the investigation."""

    serializer_class = AuditEventSerializer
    permission_classes = [IsPlatformAdmin]
    queryset = AuditEvent.objects.all()
    filterset_fields = ["action", "actor", "investigation", "target_type"]
    search_fields = ["actor_username", "action", "target_id"]


class VerifyChainView(APIView):
    permission_classes = [IsPlatformAdmin]

    @extend_schema(responses={200: dict})
    def get(self, request):
        result = verify_chain()
        return Response(result.__dict__)
