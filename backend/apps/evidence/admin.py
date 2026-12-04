from django.contrib import admin

from .models import CustodyEvent, Evidence


@admin.register(Evidence)
class EvidenceAdmin(admin.ModelAdmin):
    list_display = ("display_name", "investigation", "file_format", "size_bytes", "integrity_status", "uploaded_at")
    list_filter = ("file_format", "integrity_status")
    search_fields = ("display_name", "sha256", "md5", "sha1")
    readonly_fields = [f.name for f in Evidence._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(CustodyEvent)
class CustodyEventAdmin(admin.ModelAdmin):
    list_display = ("timestamp", "evidence", "action", "actor_username")
    list_filter = ("action",)
    readonly_fields = [f.name for f in CustodyEvent._meta.fields]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
