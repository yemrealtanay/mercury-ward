from django.apps import AppConfig


class WebConfig(AppConfig):
    """Server-rendered web interface (Sprint 5, W-01 onwards)."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.web"
    label = "web"
