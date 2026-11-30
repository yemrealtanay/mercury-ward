"""Staff list and CSV export of leads (contact consent given).

Only :class:`PublicLead` is registered: a request without contact consent is
never shown to staff here. The list is read-only.
"""

from __future__ import annotations

import csv

from django.contrib import admin
from django.http import HttpResponse
from django.utils import timezone

from .models import PublicLead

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
