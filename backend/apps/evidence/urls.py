from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import EvidenceViewSet, InvestigationEvidenceView

router = DefaultRouter()
router.register("evidence", EvidenceViewSet, basename="evidence")

urlpatterns = [
    path("investigations/<uuid:investigation_id>/evidence/", InvestigationEvidenceView.as_view(),
         name="investigation-evidence"),
    path("", include(router.urls)),
]
