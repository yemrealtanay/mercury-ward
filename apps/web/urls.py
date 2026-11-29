from django.urls import path

from . import views, views_domains, views_scans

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
    path("domains/<str:hostname>/remove/", views_domains.domain_remove, name="domain-remove"),
    path("scans/", views_scans.scan_list, name="scans"),
    path("scans/<uuid:scan_id>/", views_scans.scan_detail, name="scan-detail"),
    path("domains/<str:hostname>/checks/<slug:slug>/start/", views_scans.start,
         name="domain-check-start"),
    path("reports/", views.reports, name="reports"),
    path("audit/", views.audit, name="audit"),
]
