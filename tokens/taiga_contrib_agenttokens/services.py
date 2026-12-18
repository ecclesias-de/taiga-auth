from datetime import timedelta

from django.contrib.auth import get_user_model
from django.db import transaction
from django.utils.translation import gettext as _
from django.utils import timezone

from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.models import UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy

from .models import AccessToken, AgentTwin


@transaction.atomic
def create_twin(owner, agent_type="", by=None, request=None):
    """Creates "First Last (Agent)" with mode=service. Project memberships are set by the admin
    (role "Agent") – rights come from Taiga's normal member management."""
    User = get_user_model()
    suffix = f"-{agent_type}" if agent_type else ""
    base = f"{owner.username}-agent{suffix}"[:240]
    username, i = base, 1
    while User.objects.filter(username__iexact=username).exists():
        i += 1
        username = f"{base}-{i}"
    local, _, domain = (owner.email or f"{owner.username}@agents.invalid").partition("@")
    email = f"{local}+agent{suffix}{'' if i == 1 else i}@{domain}"
    label = f" {agent_type}" if agent_type else ""
    twin = User.objects.create(username=username, email=email,
                               full_name=f"{owner.get_full_name() or owner.username} (Agent{label})",
                               verified_email=True, accepted_terms=True, read_new_terms=True)
    twin.set_unusable_password()
    twin.save(update_fields=["password"])
    set_policy(twin, UserAuthPolicy.MODE_SERVICE, by=by, request=request)
    rel = AgentTwin.objects.create(twin=twin, owner=owner, agent_type=agent_type)
    audit.record("twin_created", request=request, user=twin, owner=owner.username,
                 by=getattr(by, "username", None))
    return rel


def token_targets(user):
    """For whom may `user` create tokens? Themselves + their twins."""
    return [user] + [t.twin for t in AgentTwin.objects.select_related("twin").filter(owner=user).order_by("id")]


def create_token(*, creator, target, name, scopes, expires_in_days, allowed_paths=None,
                 allowed_project_ids=None, request=None):
    max_days = int(conf.get("AGENT_TOKEN_MAX_DAYS"))
    days = int(expires_in_days)
    if days < 1 or days > max_days:
        raise ValueError(_("Validity must be between 1 and %(max)d days.") % {"max": max_days})
    scopes = sorted(set(scopes or []))
    if not scopes or any(s not in AccessToken.SCOPES for s in scopes):
        raise ValueError(_("Permission must be read and/or write."))
    if "write" in scopes and "read" not in scopes:
        scopes = ["read", "write"]
    tok, plain = AccessToken.generate(
        user=target, name=name[:100], scopes=scopes, allowed_paths=allowed_paths or None,
        allowed_project_ids=[int(p) for p in allowed_project_ids] if allowed_project_ids else None,
        expires_at=timezone.now() + timedelta(days=days), created_by=creator)
    audit.record("token_created", request=request, user=target, by=creator.username,
                 token=f"tgat_{tok.prefix}", name=tok.name, scopes=scopes, days=days)
    return tok, plain


def revoke(tok, by, request=None):
    if tok.revoked_at is None:
        tok.revoked_at, tok.revoked_by = timezone.now(), by
        tok.save(update_fields=["revoked_at", "revoked_by"])
        audit.record("token_revoked", request=request, user=tok.user, by=getattr(by, "username", None),
                     token=f"tgat_{tok.prefix}")
