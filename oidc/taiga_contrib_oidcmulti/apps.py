from django.apps import AppConfig


class OidcMultiConfig(AppConfig):
    name = "taiga_contrib_oidcmulti"
    verbose_name = "Taiga Auth (OIDC, multiple IdPs)"
    default_auto_field = "django.db.models.AutoField"
    auth_ext_prefix = "oidc"
    auth_ext_urls = "taiga_contrib_oidcmulti.urls"

    def ready(self):
        from taiga.auth.services import register_auth_plugin
        from taiga_contrib_authcore.registry import register_resolver
        from .login import oidc_login
        from .resolver import resolve_idp
        register_auth_plugin("oidc", oidc_login)
        register_resolver("idp", resolve_idp, order=100)

        # existing accounts in the IdP's domains sign in via SSO (authcore/assign.py)
        from django.db.models.signals import post_save
        from taiga_contrib_authcore.models import IdentityProvider
        post_save.connect(_assign_domain_users, sender=IdentityProvider,
                          dispatch_uid="taiga_contrib_oidcmulti.assign_domain_users")


def _assign_domain_users(sender, instance, raw=False, **kwargs):
    if raw:  # loaddata
        return
    from taiga_contrib_authcore.assign import assign_domain_users
    assign_domain_users(instance)
