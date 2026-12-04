from django.urls import include, path
from rest_framework.routers import DefaultRouter

from . import views

router = DefaultRouter()
router.register("reports", views.ReportViewSet, basename="report")

urlpatterns = [
    path("investigations/<uuid:investigation_id>/timeline/", views.TimelineView.as_view(),
         name="investigation-timeline"),
    path("", include(router.urls)),
]
