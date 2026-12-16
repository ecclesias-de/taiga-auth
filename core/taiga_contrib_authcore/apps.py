from django.apps import AppConfig


class AuthCoreConfig(AppConfig):
    name = "taiga_contrib_authcore"
    verbose_name = "Taiga Auth (core)"
    default_auto_field = "django.db.models.AutoField"
    auth_ext_prefix = "core"
    auth_ext_urls = "taiga_contrib_authcore.ext_urls"

    def ready(self):
        from . import checks  # noqa: F401 – registers system checks
        from . import signals  # noqa: F401
        # safe default; the mfa plugin (later in INSTALLED_APPS) replaces it with its TOTP form
        from django.contrib import admin
        from .adminlogin import DisabledAdminAuthenticationForm
        admin.site.login_form = DisabledAdminAuthenticationForm
