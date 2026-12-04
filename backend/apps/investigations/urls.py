from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import DashboardSummaryView, InvestigationViewSet

router = DefaultRouter()
router.register("investigations", InvestigationViewSet, basename="investigation")

urlpatterns = [
    path("dashboard/summary/", DashboardSummaryView.as_view(), name="dashboard-summary"),
    path("", include(router.urls)),
]
