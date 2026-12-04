"""Sign-in tokens for the cross-site deployment (TRACEHOUND_AUTH_MODE=token).

The SPA on GitHub Pages keeps the token in sessionStorage (gone when the tab closes) and
sends it as ``Authorization: Bearer ths_<secret>``. A header is never sent automatically by
the browser, so CSRF does not apply. Personal API tokens (``th_`` prefix) are handled by
``apps.tokens.authentication``. The prefixes differ, so each authenticator ignores the
other's tokens.
"""

import datetime as dt
import hashlib
import secrets

from django.conf import settings
from django.utils import timezone
from rest_framework import exceptions
from rest_framework.authentication import BaseAuthentication, get_authorization_header

from .models import SignInToken

PREFIX = "ths_"
_TOUCH_INTERVAL = dt.timedelta(minutes=1)


def _hash(raw: str) -> str:
    return hashlib.sha256(raw.encode()).hexdigest()


def issue(user) -> str:
    """Create a sign-in token and return the only copy of its secret."""
    raw = PREFIX + secrets.token_urlsafe(32)
    now = timezone.now()
    SignInToken.objects.create(user=user, key_hash=_hash(raw),
                               expires_at=now + dt.timedelta(seconds=settings.SIGNIN_TOKEN_TTL_SECONDS))
    # Housekeeping: expired tokens are useless; drop them while we are here.
    SignInToken.objects.filter(expires_at__lt=now).delete()
    return raw


def revoke(raw: str | None) -> None:
    if raw:
        SignInToken.objects.filter(key_hash=_hash(raw)).delete()


def raw_from_request(request) -> str | None:
    parts = get_authorization_header(request).split()
    if len(parts) == 2 and parts[0].lower() == b"bearer":
        raw = parts[1].decode(errors="replace")
        if raw.startswith(PREFIX):
            return raw
    return None


class SignInTokenAuthentication(BaseAuthentication):
    def authenticate(self, request):
        raw = raw_from_request(request)
        if raw is None:
            return None
        token = SignInToken.objects.select_related("user").filter(key_hash=_hash(raw)).first()
        now = timezone.now()
        if token is None or token.expires_at <= now or not token.user.is_active:
            # The SPA treats this code as "signed out" and returns to the sign-in page.
            raise exceptions.NotAuthenticated("Your sign-in has expired. Sign in again.")
        if token.last_used_at is None or now - token.last_used_at > _TOUCH_INTERVAL:
            SignInToken.objects.filter(pk=token.pk).update(last_used_at=now)
        return token.user, token

    def authenticate_header(self, request):
        return 'Bearer realm="tracehound"'
