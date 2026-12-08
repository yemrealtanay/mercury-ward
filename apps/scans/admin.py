from django.contrib import admin
from django.core.exceptions import PermissionDenied
from django.db.models import Count
from django.template.response import TemplateResponse
from django.urls import path

from explanations.loader import get_explanation

from .models import AuditLog, DomainVerification, FindingFeedback, Scan, Target


class ReadOnlyAdmin(admin.ModelAdmin):
    """No add, change or delete, and no bulk actions: staff can only look."""

    actions = None

    def has_add_permission(self, request, obj=None):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False


# Staff never see report content (findings, scan metadata, errors, reports)
# of any user, logged-in or public check. Finding (and DiscoveredAsset) is
# therefore not registered at all; FindingFeedback shows only a count per
# finding code. The other pages below show operational fields only, each
# from an explicit list, so a new model field stays hidden
# until it is added here on purpose.


@admin.register(Target)
class TargetAdmin(ReadOnlyAdmin):
    list_display = ("name", "kind", "value", "created_at")
    list_filter = ("kind",)
    search_fields = ("name", "value")
    fields = ("name", "kind", "value", "created_at")
    readonly_fields = fields
    ordering = ("-created_at",)


@admin.register(DomainVerification)
class DomainVerificationAdmin(ReadOnlyAdmin):
    """The token is a secret and is never shown here."""

    list_display = ("hostname", "user", "method", "verified_at", "last_checked_at", "created_at")
    list_filter = ("method",)
    search_fields = ("hostname", "user__username")
    fields = ("user", "hostname", "method", "verified_at", "last_checked_at", "created_at")
    readonly_fields = fields
    list_select_related = ("user",)


@admin.register(Scan)
class ScanAdmin(ReadOnlyAdmin):
    """Who, which host, which scanner, status, times and the number of findings.

    Never the findings themselves, the result metadata, coverage, the error
    text, discovered assets or reports.
    """

    list_display = (
        "id",
        "hostname",
        "scanner",
        "status",
        "user",
        "requested_by",
        "created_at",
        "started_at",
        "finished_at",
        "duration_seconds",
        "finding_count",
    )
    list_filter = ("status", "scanner", "created_at")
    search_fields = ("id", "target__value", "requested_by", "user__username")
    fields = ("id", "user", "requested_by", "hostname", "scanner", "status", "created_at",
              "started_at", "finished_at", "duration_seconds", "finding_count")
    readonly_fields = fields
    date_hierarchy = "created_at"
    list_select_related = ("target", "user")

    def get_queryset(self, request):
        # Only the shown columns are read: never error, metadata or coverage.
        return (super().get_queryset(request)
                .select_related("target", "user")
                .only("id", "target__value", "scanner", "status", "user__username",
                      "requested_by", "created_at", "started_at", "finished_at")
                .annotate(finding_count=Count("findings")))

    @admin.display(description="Host", ordering="target__value")
    def hostname(self, obj: Scan):
        return obj.target.value

    @admin.display(description="Findings", ordering="finding_count")
    def finding_count(self, obj: Scan):
        return obj.finding_count

    @admin.display(description="Duration (s)")
    def duration_seconds(self, obj: Scan):
        duration = obj.duration_seconds
        return "-" if duration is None else f"{duration:.2f}"


@admin.register(AuditLog)
class AuditLogAdmin(ReadOnlyAdmin):
    """Read-only: audit entries must never be edited or deleted by hand."""

    list_display = ("created_at", "event", "target_value", "scanner", "operator")
    list_filter = ("event", "scanner", "created_at")
    search_fields = ("target_value", "operator", "detail")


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
