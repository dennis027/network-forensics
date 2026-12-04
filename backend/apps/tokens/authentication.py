"""Bearer-token authentication: ``Authorization: Bearer th_xxxxxxxx_<secret>``.

Header-only, so CSRF does not apply. Tokens act with their owner's role; a read-only
token additionally refuses any unsafe HTTP method.
"""

import datetime as dt

from django.utils import timezone
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, get_authorization_header

from apps.core.requests import client_ip

from .models import PREFIX, ApiToken, hash_token

_TOUCH_INTERVAL = dt.timedelta(minutes=1)
SAFE_METHODS = ("GET", "HEAD", "OPTIONS")


class BearerTokenAuthentication(BaseAuthentication):
    keyword = b"bearer"

    def authenticate(self, request):
        parts = get_authorization_header(request).split()
        if not parts or parts[0].lower() != self.keyword:
            return None
        if len(parts) != 2:
            raise exceptions.AuthenticationFailed("Malformed Authorization header.")
        raw = parts[1].decode(errors="replace")
        if not raw.startswith(PREFIX):
            return None  # not ours; let another authenticator try
        token = (ApiToken.objects.select_related("user").filter(key_hash=hash_token(raw)).first())
        # One generic message for unknown, revoked, expired and inactive-user cases.
        if token is None or not token.is_active or not token.user.is_active:
            raise exceptions.AuthenticationFailed("Invalid or expired token.")
        if token.read_only and request.method not in SAFE_METHODS:
            raise exceptions.PermissionDenied("This API token is read-only.")
        now = timezone.now()
        if token.last_used_at is None or now - token.last_used_at > _TOUCH_INTERVAL:
            ApiToken.objects.filter(pk=token.pk).update(last_used_at=now, last_used_ip=client_ip(request) or None)
        return token.user, token

    def authenticate_header(self, request):
        return 'Bearer realm="api"'
