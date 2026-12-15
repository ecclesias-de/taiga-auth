from django.apps import AppConfig


class AuthCoreConfig(AppConfig):
    name = "taiga_contrib_authcore"
    verbose_name = "Taiga Auth (core)"
    default_auto_field = "django.db.models.AutoField"

    def ready(self):
        from . import checks  # noqa: F401 – registers system checks
        from . import signals  # noqa: F401
