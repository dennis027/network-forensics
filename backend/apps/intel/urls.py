from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("indicators", views.IndicatorViewSet, basename="indicator")

urlpatterns = [
    path("enrich/", views.EnrichView.as_view(), name="intel-enrich"),
    path("enrichments/<int:pk>/", views.EnrichmentDetailView.as_view(), name="intel-enrichment"),
    path("", include(router.urls)),
]
