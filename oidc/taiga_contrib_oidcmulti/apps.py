from django.apps import AppConfig


class OidcMultiConfig(AppConfig):
    name = "taiga_contrib_oidcmulti"
    verbose_name = "Taiga Auth (OIDC, multiple IdPs)"
    default_auto_field = "django.db.models.AutoField"
    auth_ext_prefix = "oidc"
    auth_ext_urls = "taiga_contrib_oidcmulti.urls"

    def ready(self):
        from taiga.auth.services import register_auth_plugin
        from .login import oidc_login
        register_auth_plugin("oidc", oidc_login)
