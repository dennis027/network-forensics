from rest_framework.permissions import SAFE_METHODS, BasePermission


class InvestigationAccess(BasePermission):
    """Object access: participants read; participants who are not viewers write."""

    def has_object_permission(self, request, view, obj):
        if request.method in SAFE_METHODS:
            return obj.is_participant(request.user)
        return obj.can_edit(request.user)
