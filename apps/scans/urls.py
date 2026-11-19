from django.urls import path

from . import api

app_name = "scans"

urlpatterns = [
    path("scans/", api.create_scan, name="scan-create"),
    path("scans/<uuid:scan_id>/", api.scan_detail, name="scan-detail"),
]
