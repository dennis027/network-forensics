from rest_framework import serializers

from .models import AuditEvent


class AuditEventSerializer(serializers.ModelSerializer):
    class Meta:
        model = AuditEvent
        fields = [
            "id", "timestamp", "actor", "actor_username", "action", "target_type", "target_id",
            "investigation", "ip_address", "details", "hash",
        ]
