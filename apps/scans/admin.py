from django.contrib import admin
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.template.response import TemplateResponse
from django.urls import path

from explanations.loader import get_explanation

from .models import (
    AuditLog,
    DiscoveredAsset,
    DomainVerification,
    Finding,
    FindingFeedback,
    Scan,
    Target,
)


class FindingInline(admin.TabularInline):
    model = Finding
    extra = 0
    fields = ("severity", "title", "location", "created_at")
    readonly_fields = ("created_at",)
    show_change_link = True


class DiscoveredAssetInline(admin.TabularInline):
    """Read-only inline: discovered assets are created by the worker only."""

    model = DiscoveredAsset
    extra = 0
    fields = ("hostname", "ip_addresses", "is_public", "source", "first_seen")
    readonly_fields = fields
    can_delete = False

    def has_add_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(Target)
class TargetAdmin(admin.ModelAdmin):
    list_display = ("name", "kind", "value", "created_at")
    list_filter = ("kind",)
    search_fields = ("name", "value")
    readonly_fields = ("created_at",)
    ordering = ("-created_at",)


@admin.register(DomainVerification)
class DomainVerificationAdmin(admin.ModelAdmin):
    """Read-only view; the token is a secret and is never shown here."""

    list_display = ("hostname", "user", "method", "verified_at", "last_checked_at", "created_at")
    list_filter = ("method",)
    search_fields = ("hostname", "user__username")
    fields = ("user", "hostname", "method", "verified_at", "last_checked_at", "created_at")
    readonly_fields = fields
    list_select_related = ("user",)

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(Scan)
class ScanAdmin(admin.ModelAdmin):
    list_display = (
        "id",
        "target",
        "scanner",
        "status",
        "user",
        "requested_by",
        "created_at",
        "started_at",
        "finished_at",
        "duration_seconds",
    )
    list_filter = ("status", "scanner", "created_at")
    search_fields = ("id", "target__value", "target__name", "requested_by", "user__username")
    readonly_fields = ("id", "created_at", "duration_seconds")
    raw_id_fields = ("user",)
    date_hierarchy = "created_at"
    list_select_related = ("target", "user")
    inlines = [FindingInline, DiscoveredAssetInline]

    @admin.display(description="Duration (s)")
    def duration_seconds(self, obj: Scan):
        duration = obj.duration_seconds
        return "-" if duration is None else f"{duration:.2f}"


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ("title", "severity", "scan", "location", "created_at")
    list_filter = ("severity", "created_at")
    search_fields = ("title", "description", "location", "scan__id")
    readonly_fields = ("created_at",)
    list_select_related = ("scan",)


@admin.register(AuditLog)
class AuditLogAdmin(admin.ModelAdmin):
    """Read-only: audit entries must never be edited or deleted by hand."""

    list_display = ("created_at", "event", "target_value", "scanner", "operator")
    list_filter = ("event", "scanner", "created_at")
    search_fields = ("target_value", "operator", "detail")

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


@admin.register(FindingFeedback)
class FindingFeedbackAdmin(admin.ModelAdmin):
    """Which finding codes users mark "not applicable" most often: counts only.

    Staff do not see other users' findings or report content, so this page
    shows one row per finding code with a count, and nothing else: no user,
    no website, no note, no single mark. Only the list page exists (no detail,
    add, change, delete or history pages), and it is read-only.
    """

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False

    def get_urls(self):
        info = self.opts.app_label, self.opts.model_name
        return [path("", self.admin_site.admin_view(self.changelist_view),
                     name="%s_%s_changelist" % info)]

    def changelist_view(self, request, extra_context=None):
        if not self.has_view_or_change_permission(request):
            raise PermissionDenied
        rows = (FindingFeedback.objects.values("code").annotate(marks=Count("id"))
                .order_by("-marks", "code"))
        context = {
            **self.admin_site.each_context(request),
            "opts": self.opts,
            "title": "Findings most often marked as not applicable",
            "rows": [{"code": r["code"], "title": get_explanation(r["code"])["title"],
                      "marks": r["marks"]} for r in rows],
        }
        return TemplateResponse(request, "admin/scans/findingfeedback/code_counts.html",
                                context)
