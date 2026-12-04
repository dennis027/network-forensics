from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import AuditEventViewSet, VerifyChainView

router = DefaultRouter()
router.register("events", AuditEventViewSet, basename="audit-event")

urlpatterns = [
    path("verify/", VerifyChainView.as_view(), name="audit-verify"),
    path("", include(router.urls)),
]
