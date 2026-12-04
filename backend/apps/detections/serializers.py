from rest_framework import serializers

from .attack import describe
from .models import Detection, Suppression, TriageStatus


class SuppressionSerializer(serializers.ModelSerializer):
    created_by = serializers.CharField(source="created_by.username", read_only=True)
    revoked_by = serializers.CharField(source="revoked_by.username", default=None, read_only=True)
    case_number = serializers.CharField(source="investigation.case_number", default=None, read_only=True)
    is_active = serializers.BooleanField(read_only=True)
    hidden_detections = serializers.IntegerField(read_only=True, default=None)

    class Meta:
        model = Suppression
        fields = ["id", "investigation", "case_number", "rule_id", "ip", "domain", "reason", "created_by",
                  "created_at", "expires_at", "revoked_at", "revoked_by", "is_active", "hidden_detections"]
        read_only_fields = fields


class SuppressionWriteSerializer(serializers.Serializer):
    investigation = serializers.UUIDField(required=False, allow_null=True)
    rule_id = serializers.CharField(required=False, allow_blank=True, max_length=64, default="")
    ip = serializers.CharField(required=False, allow_blank=True, max_length=64, default="")
    domain = serializers.CharField(required=False, allow_blank=True, max_length=255, default="")
    reason = serializers.CharField(max_length=2000)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


class DetectionSerializer(serializers.ModelSerializer):
    case_number = serializers.CharField(source="investigation.case_number", read_only=True)
    evidence_name = serializers.CharField(source="evidence.display_name", read_only=True)
    triaged_by = serializers.CharField(source="triaged_by.username", default=None, read_only=True)
    attack = serializers.SerializerMethodField()
    suppression = SuppressionSerializer(read_only=True)

    class Meta:
        model = Detection
        fields = ["id", "investigation", "case_number", "evidence", "evidence_name", "rule_id", "source", "title",
                  "severity", "confidence", "techniques", "attack", "explanation", "recommendations", "src_ip",
                  "dst_ip", "entities", "metrics", "first_seen", "last_seen", "event_count", "uids", "pivot",
                  "status", "verdict_note", "triaged_by", "triaged_at", "suppressed", "suppression", "created_at",
                  "updated_at"]
        read_only_fields = fields

    def get_attack(self, obj) -> list[dict]:
        return [describe(t) for t in obj.techniques]


class TriageSerializer(serializers.Serializer):
    status = serializers.ChoiceField(choices=TriageStatus.choices, required=False)
    verdict_note = serializers.CharField(required=False, allow_blank=True, max_length=10000)


class RuleUpdateSerializer(serializers.Serializer):
    enabled = serializers.BooleanField(required=False)
    params = serializers.DictField(required=False)
