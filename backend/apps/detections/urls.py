from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("detections", views.DetectionViewSet, basename="detection")
router.register("suppressions", views.SuppressionViewSet, basename="suppression")

urlpatterns = [
    path("detection-rules/", views.RuleListView.as_view(), name="detection-rules"),
    path("detection-rules/<str:rule_id>/", views.RuleDetailView.as_view(), name="detection-rule"),
    path("investigations/<uuid:investigation_id>/detections/run/", views.InvestigationDetectionRunView.as_view(),
         name="investigation-detections-run"),
    path("", include(router.urls)),
]
