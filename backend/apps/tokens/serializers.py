import datetime as dt

from django.conf import settings
from django.utils import timezone
from rest_framework import serializers

from .models import ApiToken


class ApiTokenSerializer(serializers.ModelSerializer):
    is_active = serializers.BooleanField(read_only=True)

    class Meta:
        model = ApiToken
        fields = ["id", "name", "prefix", "read_only", "created_at", "expires_at", "last_used_at", "last_used_ip",
                  "revoked_at", "is_active"]
        read_only_fields = fields


class CreateTokenSerializer(serializers.Serializer):
    name = serializers.CharField(max_length=100)
    read_only = serializers.BooleanField(default=False)
    expires_in_days = serializers.IntegerField(min_value=1, required=False)

    def validate_expires_in_days(self, value):
        if value > settings.API_TOKEN_MAX_DAYS:
            raise serializers.ValidationError(f"At most {settings.API_TOKEN_MAX_DAYS} days.")
        return value

    def expires_at(self):
        days = self.validated_data.get("expires_in_days", settings.API_TOKEN_DEFAULT_DAYS)
        return timezone.now() + dt.timedelta(days=days)
