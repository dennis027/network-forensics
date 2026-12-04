from functools import wraps

from django.conf import settings
from django.contrib.auth import authenticate, login, logout
from django.middleware.csrf import get_token
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from drf_spectacular.utils import extend_schema
from rest_framework import mixins, status, viewsets
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from apps.audit import actions
from apps.audit.services import record_event

from . import signin_tokens
from .models import User
from .permissions import IsPlatformAdmin
from .serializers import CurrentUserSerializer, LoginSerializer, UserAdminSerializer, UserSummarySerializer


@method_decorator(ensure_csrf_cookie, name="dispatch")
class CsrfView(APIView):
    """Sets the CSRF cookie. The SPA calls this once before its first POST."""

    permission_classes = [AllowAny]

    @extend_schema(responses={200: dict})
    def get(self, request):
        return Response({"csrfToken": get_token(request)})


def csrf_protect_in_session_mode(func):
    """csrf_protect, decided per request so tests can switch AUTH_MODE with override_settings."""
    protected = csrf_protect(func)

    @wraps(func)
    def inner(*args, **kwargs):
        return (protected if settings.AUTH_MODE == "session" else func)(*args, **kwargs)

    return inner


@method_decorator(csrf_protect_in_session_mode, name="dispatch")
class LoginView(APIView):
    """Sign in.

    Session mode: sets the session cookie. CSRF is enforced even though the caller is
    anonymous (login-CSRF). Token mode: returns a sign-in token in the body instead. A token
    the attacker's page cannot read cannot be planted in the victim's browser, so login-CSRF
    does not arise and there is no cookie to protect.
    """

    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    @extend_schema(request=LoginSerializer, responses={200: CurrentUserSerializer})
    def post(self, request):
        serializer = LoginSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        username = serializer.validated_data["username"]
        user = authenticate(request, username=username, password=serializer.validated_data["password"])
        if user is None:
            record_event(actions.AUTH_LOGIN_FAILED, request=request, details={"username": username[:150]})
            # Same message for unknown user, bad password and inactive account.
            return Response(
                {"error": {"code": "invalid_credentials", "message": "Invalid username or password.", "details": None}},
                status=status.HTTP_401_UNAUTHORIZED,
            )
        data = CurrentUserSerializer(user).data
        if settings.AUTH_MODE == "token":
            data["token"] = signin_tokens.issue(user)
            data["token_expires_in"] = settings.SIGNIN_TOKEN_TTL_SECONDS
        else:
            login(request, user)  # rotates the session key
        record_event(actions.AUTH_LOGIN, actor=user, request=request)
        return Response(data)



class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    @extend_schema(request=None, responses={204: None})
    def post(self, request):
        record_event(actions.AUTH_LOGOUT, actor=request.user, request=request)
        if settings.AUTH_MODE == "token":
            signin_tokens.revoke(signin_tokens.raw_from_request(request))
        else:
            logout(request)
        return Response(status=status.HTTP_204_NO_CONTENT)


class MeView(APIView):
    @extend_schema(responses={200: CurrentUserSerializer})
    def get(self, request):
        return Response(CurrentUserSerializer(request.user).data)


class UserDirectoryViewSet(mixins.ListModelMixin, viewsets.GenericViewSet):
    """Minimal list of active users, for assignment pickers."""

    serializer_class = UserSummarySerializer
    queryset = User.objects.filter(is_active=True).order_by("username")
    search_fields = ["username", "first_name", "last_name"]
    pagination_class = None


class UserAdminViewSet(
    mixins.ListModelMixin, mixins.RetrieveModelMixin, mixins.CreateModelMixin,
    mixins.UpdateModelMixin, viewsets.GenericViewSet,
):
    """User management. No delete: deactivate with is_active=false instead."""

    serializer_class = UserAdminSerializer
    permission_classes = [IsPlatformAdmin]
    queryset = User.objects.order_by("username")
    search_fields = ["username", "email", "first_name", "last_name"]
    filterset_fields = ["role", "is_active"]

    def perform_create(self, serializer):
        user = serializer.save()
        record_event(actions.USER_CREATED, actor=self.request.user, request=self.request, target=user,
                     details={"username": user.username, "role": user.role})

    def perform_update(self, serializer):
        before = {f: getattr(serializer.instance, f) for f in ("role", "is_active")}
        user = serializer.save()
        changes = {f: [before[f], getattr(user, f)] for f in before if before[f] != getattr(user, f)}
        if "password" in serializer.validated_data:
            changes["password"] = "changed"  # noqa: S105 - marker, not a secret
        if "password" in changes or not user.is_active:
            user.signin_tokens.all().delete()  # end the user's browser sign-ins (token mode)
        record_event(actions.USER_UPDATED, actor=self.request.user, request=self.request, target=user,
                     details={"username": user.username, "changes": changes})
