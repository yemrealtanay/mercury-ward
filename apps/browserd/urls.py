"""URLs of the browser service (``MW_ROLE=browser-service``): nothing else is served."""

from django.urls import path

from . import views

urlpatterns = [
    path("healthz", views.healthz, name="browserd-healthz"),
    path("v1/scan", views.scan, name="browserd-scan"),
]
