from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import CsrfView, LoginView, LogoutView, MeView, UserAdminViewSet, UserDirectoryViewSet

router = DefaultRouter()
router.register("users", UserAdminViewSet, basename="user-admin")
router.register("users-directory", UserDirectoryViewSet, basename="user-directory")

urlpatterns = [
    path("auth/csrf/", CsrfView.as_view(), name="auth-csrf"),
    path("auth/login/", LoginView.as_view(), name="auth-login"),
    path("auth/logout/", LogoutView.as_view(), name="auth-logout"),
    path("auth/me/", MeView.as_view(), name="auth-me"),
    path("", include(router.urls)),
]
