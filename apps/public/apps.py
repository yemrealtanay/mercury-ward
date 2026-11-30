from django.apps import AppConfig


class PublicConfig(AppConfig):
    """Public check without an account (replaces Iceberg's V1 form)."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.public"
    label = "public"
    verbose_name = "Public check"

    def ready(self):
        from . import checks  # noqa: F401  (registers the deploy checks)
