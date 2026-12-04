from django.apps import AppConfig


class TelemetryConfig(AppConfig):
    name = "apps.telemetry"

    def ready(self):
        from . import lookups  # noqa: F401 - registers the inet lookups
