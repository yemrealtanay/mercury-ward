from django.contrib import admin
from django.db.models import Count

from .models import AuditLog, DomainVerification, Scan, Target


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
# of any user, logged-in or public check. Finding and FindingFeedback are
# therefore not registered at all, and the pages below show operational
# fields only, each from an explicit list, so a new model field stays hidden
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
