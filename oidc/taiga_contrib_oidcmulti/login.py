"""Login type `oidc`: POST /api/v1/auth {type:"oidc", code} -> JWT."""
from django.db import transaction
from django.utils import timezone
from django.utils.translation import gettext as _

from taiga.base import exceptions as exc
from taiga_contrib_authcore import audit
from taiga_contrib_authcore.issue import issue_tokens
from taiga_contrib_authcore.models import ExternalIdentity
from taiga_contrib_authcore.policy import PolicyDenied

from .models import OidcOneTimeCode, sha256
from .views import COOKIE


def oidc_login(request):
    code = request.DATA.get("code")
    if not isinstance(code, str) or not code:
        raise exc.WrongArguments(_("code required"))
    with transaction.atomic():
        otc = (OidcOneTimeCode.objects.select_for_update().select_related("state", "idp", "user")
               .filter(code_hash=sha256(code)).first())
        if otc is None or otc.used_at is not None or otc.expires_at < timezone.now():
            audit.record("oidc_code_invalid", request=request, success=False, method="idp",
                         reason="unknown" if otc is None else ("used" if otc.used_at else "expired"))
            raise exc.WrongArguments(_("Login expired, please sign in again."))
        otc.used_at = timezone.now()
        otc.save(update_fields=["used_at"])
    binding = getattr(request, "COOKIES", None) or getattr(request._request, "COOKIES", {})
    if sha256(binding.get(COOKIE, "")) != otc.state.binding_hash:
        audit.record("oidc_code_invalid", request=request, success=False, method="idp", reason="binding_mismatch",
                     user=otc.user)
        raise exc.WrongArguments(_("Login expired, please sign in again."))
    try:
        data = issue_tokens(otc.user, method="idp", request=request, idp=otc.idp, auth_time=otc.auth_time)
    except PolicyDenied as e:
        audit.record("login_denied", request=request, user=otc.user, success=False, method="idp", reason=e.reason)
        raise exc.WrongArguments(_("Login denied."))
    ExternalIdentity.objects.filter(idp=otc.idp, user=otc.user).update(last_login_at=timezone.now())
    return data
