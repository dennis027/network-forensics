from django.urls import include, path
from rest_framework.routers import DefaultRouter

from .views import ApiTokenViewSet

router = DefaultRouter()
router.register("tokens", ApiTokenViewSet, basename="api-token")

urlpatterns = [path("", include(router.urls))]
