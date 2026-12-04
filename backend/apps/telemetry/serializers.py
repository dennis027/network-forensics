from rest_framework import serializers

from .models import Connection, DnsEvent, ExtractedFile, HttpEvent, SavedHunt, SensorAlert, TlsEvent, ZeekNotice

COMMON = ["id", "evidence", "investigation", "ts"]
FLOW = ["uid", "src_ip", "src_port", "dst_ip", "dst_port"]


class ConnectionSerializer(serializers.ModelSerializer):
    total_bytes = serializers.IntegerField(read_only=True)

    class Meta:
        model = Connection
        fields = [*COMMON, *FLOW, "proto", "service", "duration", "orig_bytes", "resp_bytes", "total_bytes",
                  "conn_state", "history", "missed_bytes", "orig_pkts", "resp_pkts", "local_orig", "local_resp"]


class DnsSerializer(serializers.ModelSerializer):
    class Meta:
        model = DnsEvent
        fields = [*COMMON, *FLOW, "proto", "trans_id", "query", "qtype_name", "rcode_name", "answers", "ttls",
                  "rtt", "rejected"]


class HttpSerializer(serializers.ModelSerializer):
    class Meta:
        model = HttpEvent
        fields = [*COMMON, *FLOW, "trans_depth", "method", "host", "uri", "referrer", "user_agent", "status_code",
                  "status_msg", "request_body_len", "response_body_len", "orig_mime_types", "resp_mime_types",
                  "orig_fuids", "resp_fuids"]


class TlsSerializer(serializers.ModelSerializer):
    class Meta:
        model = TlsEvent
        fields = [*COMMON, *FLOW, "version", "cipher", "server_name", "established", "resumed",
                  "validation_status", "cert_fingerprint", "subject", "issuer", "not_valid_before",
                  "not_valid_after", "san_dns", "self_signed"]


class FileSerializer(serializers.ModelSerializer):
    is_executable = serializers.BooleanField(read_only=True)
    extracted = serializers.SerializerMethodField()

    class Meta:
        model = ExtractedFile
        fields = [*COMMON, "fuid", "uid", "src_ip", "dst_ip", "source", "mime_type", "filename", "seen_bytes",
                  "total_bytes", "missing_bytes", "md5", "sha1", "sha256", "extracted", "extracted_size",
                  "is_executable"]

    def get_extracted(self, obj) -> bool:
        return bool(obj.extracted_path)


class NoticeSerializer(serializers.ModelSerializer):
    class Meta:
        model = ZeekNotice
        fields = [*COMMON, "kind", "uid", "src_ip", "src_port", "dst_ip", "dst_port", "name", "message", "sub"]


class AlertSerializer(serializers.ModelSerializer):
    class Meta:
        model = SensorAlert
        fields = [*COMMON, *FLOW, "proto", "app_proto", "signature_id", "rev", "signature", "category", "severity",
                  "action", "techniques"]


class SavedHuntSerializer(serializers.ModelSerializer):
    owner = serializers.CharField(source="owner.username", read_only=True)
    editable = serializers.SerializerMethodField()

    class Meta:
        model = SavedHunt
        fields = ["id", "name", "description", "dataset", "params", "stack_field", "owner", "shared", "editable",
                  "created_at", "updated_at"]
        read_only_fields = ["id", "owner", "editable", "created_at", "updated_at"]

    def get_editable(self, obj) -> bool:
        user = self.context["request"].user
        return obj.owner_id == user.id or user.is_platform_admin

    def validate_params(self, value):
        if not isinstance(value, dict) or len(value) > 30:
            raise serializers.ValidationError("params must be an object of explorer filters.")
        for k, v in value.items():
            if not isinstance(k, str) or not isinstance(v, str | int | float | bool) or len(str(v)) > 500:
                raise serializers.ValidationError("Each filter must be a short scalar value.")
        return {k: v for k, v in value.items() if k not in ("investigation", "evidence", "page")}
