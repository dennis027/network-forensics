from django.db import transaction
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.exceptions import PermissionDenied
from rest_framework.response import Response

from apps.audit import actions
from apps.audit.services import record_event

from .models import ApiToken
from .serializers import ApiTokenSerializer, CreateTokenSerializer


class ApiTokenViewSet(mixins.ListModelMixin, mixins.DestroyModelMixin, viewsets.GenericViewSet):
    """The caller's own API tokens. DELETE revokes (the row is kept for the record)."""

    serializer_class = ApiTokenSerializer
    pagination_class = None

    def get_queryset(self):
        return ApiToken.objects.filter(user=self.request.user)

    def _reject_token_auth(self):
        # A leaked token must not be able to mint or revoke tokens: require a session.
        if isinstance(self.request.auth, ApiToken):
            raise PermissionDenied("Manage API tokens from a signed-in browser session.")

    @extend_schema(request=CreateTokenSerializer, responses={201: dict})
    def create(self, request):
        self._reject_token_auth()
        serializer = CreateTokenSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        with transaction.atomic():
            token, raw = ApiToken.generate(
                user=request.user, name=serializer.validated_data["name"],
                read_only=serializer.validated_data["read_only"], expires_at=serializer.expires_at(),
            )
            record_event(actions.TOKEN_CREATED, actor=request.user, request=request, target=token,
                         details={"name": token.name, "prefix": token.prefix, "read_only": token.read_only,
                                  "expires_at": token.expires_at})
        return Response({**ApiTokenSerializer(token).data, "token": raw}, status=status.HTTP_201_CREATED)

    def destroy(self, request, pk=None):
        self._reject_token_auth()
        token = self.get_object()
        if token.revoked_at is None:
            with transaction.atomic():
                ApiToken.objects.filter(pk=token.pk).update(revoked_at=timezone.now())
                record_event(actions.TOKEN_REVOKED, actor=request.user, request=request, target=token,
                             details={"name": token.name, "prefix": token.prefix})
        return Response(status=status.HTTP_204_NO_CONTENT)
