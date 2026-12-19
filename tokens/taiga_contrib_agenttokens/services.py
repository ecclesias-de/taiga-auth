from datetime import timedelta

from django.utils.translation import gettext as _
from django.utils import timezone

from taiga_contrib_authcore import audit, conf

from .models import AccessToken, AgentTwin


def create_twin(owner, name="agent", by=None, request=None):
    """Kept for callers/tests: see agents.create_twin."""
    from .agents import create_twin as _create
    return _create(owner, name, by=by, request=request)


def own_twins(user, active_only=True):
    qs = AgentTwin.objects.select_related("twin", "owner").filter(owner=user)
    return qs.filter(active=True) if active_only else qs


def create_token(*, creator, name, scopes, expires_in_days, allow_human=True, twin=None, default_actor=None,
                 allowed_paths=None, allowed_project_ids=None, request=None):
    """Token of `creator`. allow_human / twin: who may act with it; default_actor without header."""
    if not allow_human and twin is None:
        raise ValueError(_("The token must be allowed to act as you or as an agent."))
    if twin is not None and (twin.owner_id != creator.id or not twin.active):
        raise ValueError(_("Tokens only for yourself or your own agents."))
    max_days = int(conf.get("AGENT_TOKEN_MAX_DAYS" if twin is not None else "TOKEN_MAX_DAYS"))
    try:
        days = int(expires_in_days)
    except (TypeError, ValueError):
        days = 0
    if days < 1 or days > max_days:
        raise ValueError(_("Validity must be between 1 and %(max)d days.") % {"max": max_days})
    scopes = sorted(set(scopes or []))
    if not scopes or any(s not in AccessToken.SCOPES for s in scopes):
        raise ValueError(_("Permission must be read and/or write."))
    if "write" in scopes and "read" not in scopes:
        scopes = ["read", "write"]
    if default_actor not in (AccessToken.ACTOR_HUMAN, AccessToken.ACTOR_AGENT):
        default_actor = AccessToken.ACTOR_HUMAN if allow_human else AccessToken.ACTOR_AGENT
    if (default_actor == AccessToken.ACTOR_HUMAN and not allow_human) or \
            (default_actor == AccessToken.ACTOR_AGENT and twin is None):
        raise ValueError(_("The default must be one of the allowed identities."))
    tok, plain = AccessToken.generate(
        user=creator, allow_human=bool(allow_human), twin=twin, default_actor=default_actor,
        name=name[:100], scopes=scopes, allowed_paths=allowed_paths or None,
        allowed_project_ids=[int(p) for p in allowed_project_ids] if allowed_project_ids else None,
        expires_at=timezone.now() + timedelta(days=days), created_by=creator)
    audit.record("token_created", request=request, user=creator, by=creator.username,
                 token=f"tgat_{tok.prefix}", name=tok.name, scopes=scopes, days=days,
                 actors=tok.actors, twin=twin.name if twin else None, default_actor=default_actor)
    return tok, plain


def revoke(tok, by, request=None):
    if tok.revoked_at is None:
        tok.revoked_at, tok.revoked_by = timezone.now(), by
        tok.save(update_fields=["revoked_at", "revoked_by"])
        audit.record("token_revoked", request=request, user=tok.user, by=getattr(by, "username", None),
                     token=f"tgat_{tok.prefix}")
