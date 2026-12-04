from django.contrib import admin

from .models import Investigation, InvestigationMember, StatusTransition


class MemberInline(admin.TabularInline):
    model = InvestigationMember
    extra = 0
    raw_id_fields = ("user", "added_by")


@admin.register(Investigation)
class InvestigationAdmin(admin.ModelAdmin):
    list_display = ("case_number", "title", "status", "priority", "lead", "created_at")
    list_filter = ("status", "priority")
    search_fields = ("case_number", "title")
    readonly_fields = ("case_number", "status", "closed_at")
    inlines = [MemberInline]


admin.site.register(StatusTransition)
