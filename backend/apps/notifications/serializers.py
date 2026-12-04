from rest_framework import serializers

from .models import Notification


class NotificationSerializer(serializers.ModelSerializer):
    case_number = serializers.CharField(source="investigation.case_number", read_only=True, default=None)

    class Meta:
        model = Notification
        fields = ["id", "kind", "severity", "title", "body", "investigation", "case_number", "link", "created_at",
                  "read_at"]
        read_only_fields = fields
