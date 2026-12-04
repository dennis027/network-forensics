from rest_framework import serializers

from .models import Enrichment, Indicator, IndicatorType, Sighting

SEVERITIES = ["low", "medium", "high", "critical"]


class IndicatorSerializer(serializers.ModelSerializer):
    created_by = serializers.CharField(source="created_by.username", read_only=True)
    case_number = serializers.CharField(source="investigation.case_number", default=None, read_only=True)
    sightings = serializers.IntegerField(source="sighting_count", read_only=True, default=0)
    last_seen = serializers.DateTimeField(read_only=True, default=None)

    class Meta:
        model = Indicator
        fields = ["id", "type", "value", "investigation", "case_number", "severity", "confidence", "source",
                  "description", "tags", "active", "expires_at", "created_by", "created_at", "updated_at",
                  "sightings", "last_seen"]
        read_only_fields = fields


class IndicatorCreateSerializer(serializers.Serializer):
    value = serializers.CharField(max_length=2048)
    type = serializers.ChoiceField(choices=IndicatorType.choices, required=False, allow_blank=True)
    investigation = serializers.UUIDField(required=False, allow_null=True)
    severity = serializers.ChoiceField(choices=SEVERITIES, default="high")
    confidence = serializers.IntegerField(min_value=0, max_value=100, default=70)
    source = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")
    description = serializers.CharField(required=False, allow_blank=True, default="", max_length=5000)
    tags = serializers.ListField(child=serializers.CharField(max_length=48), required=False, default=list,
                                 max_length=20)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


class IndicatorUpdateSerializer(serializers.Serializer):
    severity = serializers.ChoiceField(choices=SEVERITIES, required=False)
    confidence = serializers.IntegerField(min_value=0, max_value=100, required=False)
    source = serializers.CharField(max_length=120, required=False, allow_blank=True)
    description = serializers.CharField(required=False, allow_blank=True, max_length=5000)
    tags = serializers.ListField(child=serializers.CharField(max_length=48), required=False, max_length=20)
    active = serializers.BooleanField(required=False)
    expires_at = serializers.DateTimeField(required=False, allow_null=True)


class ImportSerializer(serializers.Serializer):
    text = serializers.CharField(max_length=2_000_000)
    investigation = serializers.UUIDField(required=False, allow_null=True)
    severity = serializers.ChoiceField(choices=SEVERITIES, default="high")
    confidence = serializers.IntegerField(min_value=0, max_value=100, default=70)
    source = serializers.CharField(max_length=120, required=False, allow_blank=True, default="")
    tags = serializers.ListField(child=serializers.CharField(max_length=48), required=False, default=list)


class SightingSerializer(serializers.ModelSerializer):
    case_number = serializers.CharField(source="investigation.case_number", read_only=True)
    evidence_name = serializers.CharField(source="evidence.display_name", read_only=True)

    class Meta:
        model = Sighting
        fields = ["id", "indicator", "investigation", "case_number", "evidence", "evidence_name", "field", "count",
                  "first_seen", "last_seen", "hosts"]


class EnrichmentSerializer(serializers.ModelSerializer):
    class Meta:
        model = Enrichment
        fields = ["id", "provider", "type", "value", "status", "summary", "error", "requested_at", "fetched_at"]


class EnrichRequestSerializer(serializers.Serializer):
    type = serializers.ChoiceField(choices=IndicatorType.choices, default="ip")
    value = serializers.CharField(max_length=2048)
    refresh = serializers.BooleanField(default=False)
