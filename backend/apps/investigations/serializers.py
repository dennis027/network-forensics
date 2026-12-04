from rest_framework import serializers

from apps.accounts.models import Role, User
from apps.accounts.serializers import UserSummarySerializer

from . import workflow
from .models import Investigation, InvestigationMember, InvestigationNote, Priority, StatusTransition


def _validate_lead(user):
    if user is not None and (not user.is_active or user.role == Role.VIEWER):
        raise serializers.ValidationError("The case lead must be an active, non-viewer user.")
    return user


class InvestigationListSerializer(serializers.ModelSerializer):
    lead = UserSummarySerializer(read_only=True)
    member_count = serializers.IntegerField(read_only=True)

    class Meta:
        model = Investigation
        fields = ["id", "case_number", "title", "status", "priority", "lead", "member_count", "is_demo",
                  "created_at", "updated_at", "closed_at"]


class InvestigationDetailSerializer(serializers.ModelSerializer):
    lead = UserSummarySerializer(read_only=True)
    created_by = UserSummarySerializer(read_only=True)
    allowed_transitions = serializers.SerializerMethodField()
    permissions = serializers.SerializerMethodField()

    class Meta:
        model = Investigation
        fields = ["id", "case_number", "title", "summary", "status", "priority", "lead", "created_by",
                  "created_at", "updated_at", "closed_at", "is_demo", "allowed_transitions", "permissions"]

    def get_allowed_transitions(self, obj):
        return sorted(workflow.allowed_targets(obj.status))

    def get_permissions(self, obj):
        user = self.context["request"].user
        return {"can_edit": obj.can_edit(user), "can_manage_members": obj.can_manage_members(user)}


class InvestigationWriteSerializer(serializers.Serializer):
    title = serializers.CharField(max_length=200)
    summary = serializers.CharField(required=False, allow_blank=True, max_length=20000)
    priority = serializers.ChoiceField(choices=Priority.choices, required=False)
    lead = serializers.PrimaryKeyRelatedField(queryset=User.objects.all(), required=False, allow_null=True)

    def validate_lead(self, value):
        return _validate_lead(value)


class TransitionSerializer(serializers.Serializer):
    to_status = serializers.ChoiceField(choices=workflow.STATUS_CHOICES)
    reason = serializers.CharField(required=False, allow_blank=True, default="", max_length=5000)


class StatusTransitionSerializer(serializers.ModelSerializer):
    actor = UserSummarySerializer(read_only=True)

    class Meta:
        model = StatusTransition
        fields = ["id", "from_status", "to_status", "actor", "reason", "created_at"]


class MemberSerializer(serializers.ModelSerializer):
    user = UserSummarySerializer(read_only=True)
    added_by = UserSummarySerializer(read_only=True)

    class Meta:
        model = InvestigationMember
        fields = ["user", "added_by", "added_at"]


class AddMemberSerializer(serializers.Serializer):
    user = serializers.PrimaryKeyRelatedField(queryset=User.objects.filter(is_active=True))


class NoteSerializer(serializers.ModelSerializer):
    author = UserSummarySerializer(read_only=True)
    evidence_name = serializers.CharField(source="evidence.display_name", read_only=True, default=None)
    can_edit = serializers.SerializerMethodField()

    class Meta:
        model = InvestigationNote
        fields = ["id", "body", "author", "evidence", "evidence_name", "pinned", "edited", "created_at",
                  "updated_at", "can_edit"]

    def get_can_edit(self, obj):
        request = self.context.get("request")
        return bool(request and obj.author_id == request.user.id and obj.investigation.can_edit(request.user))


class NoteWriteSerializer(serializers.Serializer):
    body = serializers.CharField(max_length=50000)
    evidence = serializers.UUIDField(required=False, allow_null=True)
    pinned = serializers.BooleanField(required=False, default=False)


class NoteUpdateSerializer(serializers.Serializer):
    body = serializers.CharField(max_length=50000, required=False)
    pinned = serializers.BooleanField(required=False)
