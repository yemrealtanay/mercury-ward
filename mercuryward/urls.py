from django.contrib import admin
from django.urls import include, path

from apps.web.views import AdminLoginView

urlpatterns = [
    # Before admin.site.urls: the admin login gets the failed-login limits (W-05).
    path("admin/login/", AdminLoginView.as_view(), name="admin-login"),
    path("admin/", admin.site.urls),
    path("", include("apps.core.urls")),
    path("api/", include("apps.scans.urls")),
    path("", include("apps.web.urls")),
]
