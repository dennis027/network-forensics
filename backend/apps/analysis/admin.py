from django.contrib import admin

from .models import AnalysisJob


@admin.register(AnalysisJob)
class AnalysisJobAdmin(admin.ModelAdmin):
    list_display = ("id", "evidence", "pipeline_version", "status", "stage", "created_at", "finished_at")
    list_filter = ("status", "pipeline_version")
    readonly_fields = [f.name for f in AnalysisJob._meta.fields]
