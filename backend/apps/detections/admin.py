from django.contrib import admin

from .models import Detection, DetectionRun, RuleConfig, Suppression


@admin.register(Detection)
class DetectionAdmin(admin.ModelAdmin):
    list_display = ["title", "severity", "status", "rule_id", "investigation", "first_seen"]
    list_filter = ["severity", "status", "rule_id", "source"]
    readonly_fields = [f.name for f in Detection._meta.fields]


admin.site.register(RuleConfig)
admin.site.register(Suppression)
admin.site.register(DetectionRun)
