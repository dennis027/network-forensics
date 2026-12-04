from rest_framework import serializers

from .models import AnalysisJob


class AnalysisJobSerializer(serializers.ModelSerializer):
    requested_by = serializers.CharField(source="requested_by.username", default=None, read_only=True)
    duration_seconds = serializers.FloatField(read_only=True)

    class Meta:
        model = AnalysisJob
        fields = ["id", "evidence", "pipeline_version", "status", "stage", "progress", "error", "requested_by",
                  "created_at", "started_at", "finished_at", "duration_seconds", "stats"]
        read_only_fields = fields
