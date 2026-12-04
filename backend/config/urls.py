from django.conf import settings
from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import SpectacularAPIView, SpectacularSwaggerView

urlpatterns = [
    path("api/", include("apps.core.urls")),
    path("api/", include("apps.accounts.urls")),
    path("api/audit/", include("apps.audit.urls")),
    path("api/", include("apps.investigations.urls")),
    path("api/", include("apps.evidence.urls")),
    path("api/", include("apps.tokens.urls")),
    path("api/", include("apps.notifications.urls")),
    path("api/", include("apps.ops.urls")),
    path("api/telemetry/", include("apps.telemetry.urls")),
    path("api/", include("apps.detections.urls")),
    path("api/intel/", include("apps.intel.urls")),
    path("api/", include("apps.reports.urls")),
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="api-docs"),
]

if settings.ADMIN_ENABLED:
    urlpatterns.append(path("admin/", admin.site.urls))
