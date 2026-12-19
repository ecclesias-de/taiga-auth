"""Login policy: may this user get a token this way?

Every plugin issues JWTs exclusively via `issue.issue_tokens()`, which calls
`assert_can_issue()`. The middleware locks all other ways (normal, register).
"""
from django.db import transaction
from django.db.models import F
from django.utils import timezone

from . import conf
from .models import UserAuthPolicy, ExternalIdentity
from .netutil import client_ip, in_networks

METHOD_LOCAL_MFA = "local_mfa"
METHOD_IDP = "idp"


class PolicyDenied(Exception):
    def __init__(self, reason):
        super().__init__(reason)
        self.reason = reason


def get_policy(user):
    if user is None or not getattr(user, "pk", None):
        return None
    try:
        return UserAuthPolicy.objects.select_related("idp").get(user_id=user.pk)
    except UserAuthPolicy.DoesNotExist:
        return None


def _user_ok(user):
    return user is not None and user.is_active and not getattr(user, "is_system", False)


def assert_can_issue(user, method, request, idp=None):
    """Raises PolicyDenied if `user` must not get a JWT via `method`. Returns the policy."""
    if not _user_ok(user):
        raise PolicyDenied("user_inactive")
    pol = get_policy(user)
    if pol is None:
        raise PolicyDenied("no_policy")
    if pol.mode == UserAuthPolicy.MODE_SERVICE:
        raise PolicyDenied("service_user")
    if method == METHOD_LOCAL_MFA:
        if pol.mode == UserAuthPolicy.MODE_LOCAL_MFA:
            return pol
        if pol.mode == UserAuthPolicy.MODE_BREAKGLASS:
            if in_networks(client_ip(request), conf.get("BREAKGLASS_NETWORKS")):
                return pol
            raise PolicyDenied("breakglass_network")
        if pol.mode == UserAuthPolicy.MODE_IDP and pol.allow_local:
            return pol  # IdP account with local login allowed (per user, default off)
        raise PolicyDenied("wrong_method")
    if method == METHOD_IDP:
        if pol.mode != UserAuthPolicy.MODE_IDP or idp is None or pol.idp_id != idp.pk:
            raise PolicyDenied("wrong_method")
        if not idp.enabled:
            raise PolicyDenied("idp_disabled")
        return pol
    raise PolicyDenied("unknown_method")


def method_claim(pol, method=None) -> str:
    """Value of the JWT claim `tam`: how the user signed in, matching the current policy.
    IdP accounts with allow_local that signed in locally get "local_mfa"."""
    if pol.mode == UserAuthPolicy.MODE_IDP:
        if method == METHOD_LOCAL_MFA and pol.allow_local:
            return METHOD_LOCAL_MFA
        return f"idp:{pol.idp.slug}"
    return pol.mode


def claim_matches(pol, tam) -> bool:
    if tam == method_claim(pol):
        return True
    return pol.mode == UserAuthPolicy.MODE_IDP and pol.allow_local and tam == METHOD_LOCAL_MFA


def check_token_claims(user, claims, request=None):
    """Checks JWT claims (access or refresh) against the current policy.
    Returns None if OK, otherwise the reason as a string."""
    if not _user_ok(user):
        return "user_inactive"
    pol = getattr(user, "_authcore_policy", None) or get_policy(user)
    if pol is None:
        return "no_policy"
    if pol.mode == UserAuthPolicy.MODE_SERVICE:
        return "service_user"
    if not claim_matches(pol, claims.get("tam")):
        return "method_changed"
    if claims.get("tep") != pol.token_epoch:
        return "epoch_changed"
    if pol.mode == UserAuthPolicy.MODE_IDP and str(claims.get("tam", "")).startswith("idp:"):
        if not pol.idp.enabled:
            return "idp_disabled"
        if not ExternalIdentity.objects.filter(idp_id=pol.idp_id, user_id=user.pk).exists():
            return "identity_unlinked"
    if pol.mode == UserAuthPolicy.MODE_BREAKGLASS and request is not None:
        if not in_networks(client_ip(request), conf.get("BREAKGLASS_NETWORKS")):
            return "breakglass_network"
    return None


@transaction.atomic
def set_policy(user, mode, idp=None, by=None, request=None, allow_local=None):
    """Sets/changes the policy. Every change invalidates all existing JWTs of the user.
    allow_local: None = keep the current value (only meaningful for mode=idp, otherwise False)."""
    from . import audit
    pol, created = UserAuthPolicy.objects.select_for_update().get_or_create(
        user=user, defaults={"mode": mode, "idp": idp, "updated_by": by})
    if mode != UserAuthPolicy.MODE_IDP:
        allow_local = False
    elif allow_local is None:
        allow_local = pol.allow_local if not created else False
    old = None if created else (pol.mode, pol.idp_id, pol.allow_local)
    new = (mode, idp.pk if idp else None, bool(allow_local))
    if not created and old == new:
        return pol
    pol.mode, pol.idp, pol.allow_local, pol.updated_by, pol.updated_at = mode, idp, bool(allow_local), by, timezone.now()
    if not created:
        pol.token_epoch += 1
    pol.full_clean()
    pol.save()
    audit.record("policy_changed", request=request, user=user,
                 data_old=old and {"mode": old[0], "idp_id": old[1], "allow_local": old[2]},
                 data_new={"mode": mode, "idp": idp.slug if idp else None, "allow_local": bool(allow_local)},
                 by=getattr(by, "username", None))
    return pol


def revoke_all_tokens(user, by=None, request=None, reason="manual"):
    """Invalidates all JWTs of the user (epoch +1)."""
    from . import audit
    UserAuthPolicy.objects.filter(user_id=user.pk).update(token_epoch=F("token_epoch") + 1)
    audit.record("tokens_revoked", request=request, user=user, reason=reason, by=getattr(by, "username", None))

