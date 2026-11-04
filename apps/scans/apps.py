from django.apps import AppConfig


class ScansConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.scans"
    verbose_name = "Scans"

    def ready(self) -> None:
        # Importing the scanners package registers the built-in scanners in
        # ``scanners.registry.scanners``. Done here (and not at module import
        # time) because scanners need the app registry to be ready.
        import scanners  # noqa: F401
