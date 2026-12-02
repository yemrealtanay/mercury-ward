from django.urls import path

from . import views, views_audit, views_checks, views_domains, views_reports, views_scans

app_name = "web"

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", views.LoginView.as_view(), name="login"),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path("domains/", views_domains.domain_list, name="domains"),
    path("domains/<str:hostname>/", views_domains.domain_detail, name="domain-detail"),
    path("domains/<str:hostname>/quick-check/", views_domains.quick_check, name="domain-quick-check"),
    path("domains/<str:hostname>/verify/", views_domains.verify_start, name="domain-verify"),
    path("domains/<str:hostname>/verify/new-code/", views_domains.verify_rotate,
         name="domain-verify-rotate"),
    path("domains/<str:hostname>/verify/check/", views_domains.verify_check,
         name="domain-verify-check"),
    path("domains/<str:hostname>/verify/send/", views_domains.send_web_person,
         name="domain-verify-send"),
    path("domains/<str:hostname>/monitoring/", views_domains.monitor_set,
         name="domain-monitor"),
    path("domains/<str:hostname>/remove/", views_domains.domain_remove, name="domain-remove"),
    path("scans/", views_scans.scan_list, name="scans"),
    path("scans/<uuid:scan_id>/", views_scans.scan_detail, name="scan-detail"),
    path("domains/<str:hostname>/checks/<slug:slug>/start/", views_scans.start,
         name="domain-check-start"),
    path("reports/", views_reports.report_list, name="reports"),
    path("scans/<uuid:scan_id>/reports/<slug:kind>/", views_reports.report_html,
         name="report-html"),
    path("scans/<uuid:scan_id>/reports/<slug:kind>/pdf/", views_reports.report_pdf_download,
         name="report-pdf"),
    path("scans/<uuid:scan_id>/reports/<slug:kind>/pdf/prepare/", views_reports.report_pdf_prepare,
         name="report-pdf-prepare"),
    path("audit/", views_audit.audit, name="audit"),
    # W-08: website checks (one result for the scans of a quick check / monitoring run)
    path("results/", views_checks.check_list, name="checks"),
    path("results/<uuid:check_id>/", views_checks.check_detail, name="check-detail"),
    path("results/<uuid:check_id>/not-applicable/", views_checks.check_mark_not_applicable,
         name="check-mark-not-applicable"),
    path("results/<uuid:check_id>/not-applicable/undo/", views_checks.check_unmark_not_applicable,
         name="check-unmark-not-applicable"),
    path("results/<uuid:check_id>/reports/<slug:kind>/", views_checks.check_report_html,
         name="check-report-html"),
    path("results/<uuid:check_id>/reports/<slug:kind>/pdf/", views_checks.check_pdf_download,
         name="check-report-pdf"),
    path("results/<uuid:check_id>/reports/<slug:kind>/pdf/prepare/",
         views_checks.check_pdf_prepare, name="check-report-pdf-prepare"),
]
