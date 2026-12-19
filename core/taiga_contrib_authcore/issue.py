"""The ONLY place where the auth plugins issue Taiga JWTs.

Replaces `taiga.auth.services.make_auth_response_data` (same response format), but
1. checks the login policy first (`assert_can_issue`) and
2. writes the claims `tam` (login method), `tep` (token epoch) and `auth_time` into the token.
   Taiga copies all refresh claims into the access token and keeps them on rotation.
"""
import time

from django.contrib.auth.models import update_last_login

from taiga.auth.settings import api_settings
from taiga.auth.tokens import RefreshToken
from taiga.users.serializers import UserAdminSerializer

from . import audit
from .policy import assert_can_issue, method_claim, PolicyDenied  # noqa: F401 (re-export)


def issue_tokens(user, *, method, request, idp=None, auth_time=None, extra_audit=None):
    pol = assert_can_issue(user, method, request, idp=idp)
    data = dict(UserAdminSerializer(user).data)
    refresh = RefreshToken.for_user(user)
    refresh["tam"] = method_claim(pol, method)
    refresh["tep"] = pol.token_epoch
    refresh["auth_time"] = int(auth_time or time.time())
    data["refresh"] = str(refresh)
    data["auth_token"] = str(refresh.access_token)
    if api_settings.UPDATE_LAST_LOGIN:
        update_last_login(None, user)
    audit.record("login_ok", request=request, user=user, method=method,
                 idp=idp.slug if idp else "", **(extra_audit or {}))
    return data
