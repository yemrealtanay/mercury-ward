from django.urls import path

from . import views

app_name = "web"

urlpatterns = [
    path("", views.home, name="home"),
    path("login/", views.LoginView.as_view(), name="login"),
    path("logout/", views.LogoutView.as_view(), name="logout"),
    path("domains/", views.domains, name="domains"),
    path("scans/", views.scans, name="scans"),
    path("reports/", views.reports, name="reports"),
    path("audit/", views.audit, name="audit"),
]
