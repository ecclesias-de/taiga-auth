from django.apps import AppConfig


class AgentTokensConfig(AppConfig):
    name = "taiga_contrib_agenttokens"
    verbose_name = "Taiga Auth (access tokens and agents)"
    default_auto_field = "django.db.models.AutoField"
    auth_ext_prefix = "tokens"
    auth_ext_urls = "taiga_contrib_agenttokens.urls"

    def ready(self):
        from . import checks, history, signals  # noqa: F401 - checks register themselves
        signals.connect()
        history.connect()
