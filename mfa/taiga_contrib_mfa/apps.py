from django.apps import AppConfig


class MfaConfig(AppConfig):
    name = "taiga_contrib_mfa"
    verbose_name = "Taiga Auth (MFA for local accounts)"
    default_auto_field = "django.db.models.AutoField"
    auth_ext_prefix = "mfa"
    auth_ext_urls = "taiga_contrib_mfa.urls"

    def ready(self):
        from django.contrib import admin
        from taiga.auth.services import register_auth_plugin
        from .login import local_mfa_login
        from .adminlogin import MfaAdminAuthenticationForm

        from taiga_contrib_authcore.registry import register_resolver
        register_auth_plugin("local_mfa", local_mfa_login)
        # fallback for everything that is not an IdP (also unknown addresses: no enumeration)
        register_resolver("password", lambda email, **kw: {"method": "password"}, order=1000)
        admin.site.login_form = MfaAdminAuthenticationForm
        admin.site.login_template = "taiga_contrib_mfa/admin_login.html"
