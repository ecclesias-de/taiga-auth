"""Existing accounts in an IdP's email domains sign in via that IdP (mode=idp, "pre-assignment").

The account is linked at its first OIDC login (verified email + domain, oidcmulti/flows.py) and
keeps its username. Local login afterwards only with UserAuthPolicy.allow_local (per user, default off).

Called by
- authcore_rollout (users without a policy whose domain belongs to an IdP),
- saving an IdentityProvider (enabled, new/changed email_domains) – signal in oidcmulti,
- authcore_assign_idp (manual, with dry-run).
Only with the oidcmulti plugin: without it an IdP account could not sign in at all.
"""
from django.apps import apps
from django.contrib.auth import get_user_model

from .models import ExternalIdentity, IdentityProvider, UserAuthPolicy
from .policy import set_policy


def enabled():
    return apps.is_installed("taiga_contrib_oidcmulti")


def idp_for_email(email):
    return next((i for i in IdentityProvider.objects.filter(enabled=True) if i.matches_email_domain(email)), None)


def candidates(idp, include_breakglass=False):
    """[(user, reason_or_None)] of active accounts in the IdP's domains; reason = why skipped."""
    out = []
    User = get_user_model()
    for domain in idp.email_domains or []:
        for u in User.objects.filter(email__iendswith="@" + domain.lower(), is_system=False, is_active=True):
            pol = getattr(u, "auth_policy", None)
            reason = None
            if pol and pol.mode == UserAuthPolicy.MODE_SERVICE:
                reason = "service account"
            elif pol and pol.mode == UserAuthPolicy.MODE_BREAKGLASS and not include_breakglass:
                reason = "breakglass"
            elif pol and pol.mode == UserAuthPolicy.MODE_IDP and pol.idp_id == idp.pk:
                reason = "already assigned"
            elif pol and pol.mode == UserAuthPolicy.MODE_IDP:
                reason = f"assigned to {pol.idp.slug}"
            elif ExternalIdentity.objects.filter(user=u).exclude(idp=idp).exists():
                reason = "linked to another IdP"
            out.append((u, reason))
    return out


def assign_domain_users(idp, by=None, request=None, apply=True, include_breakglass=False):
    """Switches the candidates to mode=idp. Returns the list of switched users."""
    if not idp.enabled:
        return []
    done = []
    for u, reason in candidates(idp, include_breakglass):
        if reason is None:
            if apply:
                set_policy(u, UserAuthPolicy.MODE_IDP, idp, by=by, request=request, allow_local=False)
            done.append(u)
    return done
