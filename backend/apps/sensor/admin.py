from django.contrib import admin

from .models import IngestedFile


@admin.register(IngestedFile)
class IngestedFileAdmin(admin.ModelAdmin):
    list_display = ("name", "status", "size_bytes", "evidence", "ingested_at")
    list_filter = ("status",)
    readonly_fields = [f.name for f in IngestedFile._meta.fields]
