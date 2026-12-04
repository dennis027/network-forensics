from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("connections", views.ConnectionViewSet, basename="telemetry-connection")
router.register("dns", views.DnsViewSet, basename="telemetry-dns")
router.register("http", views.HttpViewSet, basename="telemetry-http")
router.register("tls", views.TlsViewSet, basename="telemetry-tls")
router.register("files", views.FileViewSet, basename="telemetry-file")
router.register("notices", views.NoticeViewSet, basename="telemetry-notice")
router.register("alerts", views.AlertViewSet, basename="telemetry-alert")
router.register("packet-views", views.PacketViewViewSet, basename="packet-view")
router.register("hunts", views.SavedHuntViewSet, basename="saved-hunt")

urlpatterns = [
    path("summary/", views.TelemetrySummaryView.as_view(), name="telemetry-summary"),
    path("stack/", views.StackView.as_view(), name="telemetry-stack"),
    path("hunt-library/", views.HuntLibraryView.as_view(), name="telemetry-hunt-library"),
    path("graph/", views.GraphView.as_view(), name="telemetry-graph"),
    path("histogram/", views.HistogramView.as_view(), name="telemetry-histogram"),
    path("", include(router.urls)),
]
