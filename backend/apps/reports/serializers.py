from rest_framework import serializers

from .models import Report


class ReportSerializer(serializers.ModelSerializer):
    case_number = serializers.CharField(source="investigation.case_number", read_only=True)
    investigation_title = serializers.CharField(source="investigation.title", read_only=True)
    created_by = serializers.CharField(source="created_by.display_name", read_only=True)
    finalized_by = serializers.CharField(source="finalized_by.display_name", default=None, read_only=True)

    class Meta:
        model = Report
        fields = ["id", "investigation", "case_number", "investigation_title", "title", "summary", "conclusions",
                  "options", "status", "created_by", "created_at", "updated_at", "finalized_by", "finalized_at",
                  "snapshot_sha256"]
        read_only_fields = fields


class ReportCreateSerializer(serializers.Serializer):
    investigation = serializers.UUIDField()
    title = serializers.CharField(max_length=200)
    summary = serializers.CharField(required=False, allow_blank=True, default="", max_length=50_000)
    conclusions = serializers.CharField(required=False, allow_blank=True, default="", max_length=50_000)
    options = serializers.DictField(child=serializers.BooleanField(), required=False, default=dict)


class ReportUpdateSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200, required=False)
    summary = serializers.CharField(required=False, allow_blank=True, max_length=50_000)
    conclusions = serializers.CharField(required=False, allow_blank=True, max_length=50_000)
    options = serializers.DictField(child=serializers.BooleanField(), required=False)
