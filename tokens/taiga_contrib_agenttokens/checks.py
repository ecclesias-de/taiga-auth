"""System checks of the agenttokens plugin (manage.py check --tag security)."""
from django.apps import apps
from django.core import checks

from taiga_contrib_authcore import conf


@checks.register(checks.Tags.security)
def check_agent_settings(app_configs=None, **kwargs):
    errors = []
    if conf.get("AGENTS") and not conf.get("AGENT_NETWORKS"):
        errors.append(checks.Error(
            "TAIGA_AUTH_AGENTS is on but TAIGA_AUTH_AGENT_NETWORKS is empty: agent requests would be refused "
            "everywhere. Set the network of the agent gateway.", id="agenttokens.E001"))
    if conf.get("EXCHANGE_IDPS"):
        if not apps.is_installed("taiga_contrib_oidcmulti"):
            errors.append(checks.Error("TAIGA_AUTH_EXCHANGE_IDPS needs the oidcmulti plugin", id="agenttokens.E002"))
        if not conf.get("EXCHANGE_AUDIENCE"):
            errors.append(checks.Error("TAIGA_AUTH_EXCHANGE_IDPS is set but TAIGA_AUTH_EXCHANGE_AUDIENCE is empty",
                                       id="agenttokens.E003"))
    return errors


@checks.register(checks.Tags.security)
def check_agent_data(app_configs=None, **kwargs):
    """Database state; silent if the tables do not exist yet (before migrate)."""
    try:
        from taiga_contrib_authcore.models import IdentityProvider
        from .models import ProjectAgentSettings
        out = []
        slugs = conf.get("EXCHANGE_IDPS") or []
        known = set(IdentityProvider.objects.filter(slug__in=slugs).values_list("slug", flat=True))
        for s in slugs:
            if s not in known:
                out.append(checks.Warning(f"TAIGA_AUTH_EXCHANGE_IDPS: unknown IdP {s!r}", id="agenttokens.W001"))
        if conf.get("AGENTS"):
            Project = apps.get_model("projects", "Project")
            missing = Project.objects.exclude(
                pk__in=ProjectAgentSettings.objects.filter(default_role__isnull=False).values("project_id")).count()
            if missing:
                out.append(checks.Warning(
                    f"{missing} project(s) without an agent role", hint="run manage.py agenttokens_sync",
                    id="agenttokens.W002"))
        return out
    except Exception:  # noqa: BLE001
        return []
