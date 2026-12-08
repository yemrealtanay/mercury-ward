"""Staff lists of the public check: every request, and the leads with their CSV.

* :class:`PublicScanRequestAdmin` ("Free check requests"): every form
  submission, so staff can see that a request came in. Contact details and
  progress only (name, e-mail, company, website, status, traffic light,
  whether contact was agreed to). Never the confirmation token, the report,
  the findings, PDFs or the scans: staff do not see or download reports.
  Read-only, no actions, so no CSV. A request without contact consent
  carries :data:`NO_CONSENT_WARNING` in the list and on its page.
* :class:`PublicLeadAdmin` ("Leads (contact consent)"): only confirmed
  requests whose sender agreed to be contacted; the only CSV export.
"""

from __future__ import annotations

import csv

from django.contrib import admin
from django.http import HttpResponse
from django.utils import timezone

from .models import PublicLead, PublicScanRequest

NO_CONSENT_WARNING = "No contact consent: do not contact this person."

CSV_FIELDS = ("confirmed_at", "full_name", "company", "email", "hostname", "light",
              "consent_version", "consented_at")


def csv_cell(value) -> str:
    """Text for one cell; a leading = + - @ (or tab/CR) is escaped so spreadsheets
    never run it as a formula."""
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return text


def leads_csv(queryset) -> HttpResponse:
    stamp = timezone.now().strftime("%Y%m%d-%H%M")
    response = HttpResponse(content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="mercury-ward-leads-{stamp}.csv"'
    response.write("﻿")  # BOM: spreadsheet programs open UTF-8 correctly
    writer = csv.writer(response)
    writer.writerow(CSV_FIELDS)
    for lead in queryset.order_by("-confirmed_at"):
        row = []
        for name in CSV_FIELDS:
            value = getattr(lead, name)
            if hasattr(value, "isoformat"):
                value = value.isoformat(timespec="seconds")
            row.append(csv_cell(value))
        writer.writerow(row)
    return response


@admin.register(PublicLead)
class PublicLeadAdmin(admin.ModelAdmin):
    list_display = ("confirmed_at", "full_name", "company", "email", "hostname", "light",
                    "notified_at")
    list_filter = ("light", "consent_version")
    search_fields = ("full_name", "company", "email", "hostname")
    date_hierarchy = "confirmed_at"
    fields = ("full_name", "company", "email", "hostname", "light", "consent_version",
              "consented_at", "confirmed_at", "notified_at", "created_at")
    readonly_fields = fields
    actions = ["export_csv"]

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    @admin.action(description="Export selected leads as CSV", permissions=["view"])
    def export_csv(self, request, queryset):
        return leads_csv(queryset)


@admin.register(PublicScanRequest)
class PublicScanRequestAdmin(admin.ModelAdmin):
    """Read-only list of every free check request (no report content, no CSV)."""

    list_display = ("created_at", "email", "full_name", "company", "hostname", "status", "light",
                    "contact_consent_label", "confirmed_at", "finished_at")
    list_filter = ("status", "light", "contact_consent")
    search_fields = ("email", "hostname", "company")
    date_hierarchy = "created_at"
    # An explicit list: the token hash, its expiry and the scans (the report)
    # are never shown, and a new model field stays hidden until added here.
    fields = ("contact_warning", "created_at", "email", "full_name", "company", "hostname",
              "status", "light", "contact_consent_label", "contact_consent_at",
              "consent_version", "authorised_at", "confirmed_at", "scans_started_at",
              "finished_at")
    readonly_fields = fields
    actions = None

    def get_queryset(self, request):
        # Only the shown columns are read; the token hash is never loaded.
        return super().get_queryset(request).only(
            "id", "email", "full_name", "company", "hostname", "status", "light",
            "contact_consent", "contact_consent_at", "consent_version", "authorised_at",
            "created_at", "confirmed_at", "scans_started_at", "finished_at")

    @admin.display(description="Contact consent", ordering="contact_consent")
    def contact_consent_label(self, obj):
        # The warning sits in the same cell as "No", so it cannot scroll out of view.
        return "Yes" if obj.contact_consent else f"No. {NO_CONSENT_WARNING}"

    @admin.display(description="Contact")
    def contact_warning(self, obj):
        return "" if obj.contact_consent else NO_CONSENT_WARNING

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False

    def has_delete_permission(self, request, obj=None):
        return False
