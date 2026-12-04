from rest_framework import serializers

from apps.accounts.serializers import UserSummarySerializer

from .models import CustodyEvent, Evidence


class EvidenceSerializer(serializers.ModelSerializer):
    uploaded_by = UserSummarySerializer(read_only=True)
    case_number = serializers.CharField(source="investigation.case_number", read_only=True)
    analysis = serializers.SerializerMethodField()

    class Meta:
        model = Evidence
        fields = [
            "id", "investigation", "case_number", "display_name", "description", "source", "acquired_at",
            "file_format", "size_bytes", "md5", "sha1", "sha256", "uploaded_by", "uploaded_at",
            "integrity_status", "last_verified_at", "analysis",
        ]
        read_only_fields = fields

    def get_analysis(self, obj):
        """Latest analysis job summary (Phase 3); null before any analysis ran."""
        job = getattr(obj, "latest_job", None)
        if job is None:
            jobs = getattr(obj, "analysis_jobs", None)
            job = jobs.order_by("-created_at").first() if jobs is not None else None
        if job is None:
            return None
        return {"id": job.id, "status": job.status, "stage": job.stage, "progress": job.progress,
                "error": job.error, "finished_at": job.finished_at}


class EvidenceMetadataSerializer(serializers.Serializer):
    description = serializers.CharField(required=False, allow_blank=True, max_length=10000)
    source = serializers.CharField(required=False, allow_blank=True, max_length=255)
    acquired_at = serializers.DateTimeField(required=False, allow_null=True)


class UploadParamsSerializer(EvidenceMetadataSerializer):
    filename = serializers.CharField(max_length=1024)


class CustodyEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = CustodyEvent
        fields = ["id", "action", "actor", "actor_username", "timestamp", "ip_address", "details"]
