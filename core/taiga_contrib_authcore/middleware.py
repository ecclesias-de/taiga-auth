"""AuthPolicyMiddleware: enforces "no JWT without a satisfied login policy" at the
endpoints that are hard-coded in the Taiga core and cannot be replaced by plugins.

Deny by default: POST /api/v1/auth is only let through for registered plugin types,
and only with a JSON body (so a different parser cannot read a different `type`
than we do).
"""
import json
import re

from django.utils import translation
from django.utils.translation import gettext as _
from django.conf import settings
from django.http import JsonResponse

from . import audit, conf
from .netutil import client_ip, in_networks

RE_AUTH = re.compile(r"^/api/v1/auth/?$")
RE_REGISTER = re.compile(r"^/api/v1/auth/register/?$")
RE_REFRESH = re.compile(r"^/api/v1/auth/refresh/?$")
RE_APP_TOKENS = re.compile(r"^/api/v1/(applications|application-tokens)(/|$)")
RE_PW_RECOVERY = re.compile(r"^/api/v1/users/password_recovery/?$")
RE_PW_FROM_RECOVERY = re.compile(r"^/api/v1/users/change_password_from_recovery/?$")
RE_ADMIN = re.compile(r"^/admin(/|$)")

# All ways to issue tokens in taiga-back that this middleware covers (or that are
# harmless). tests/test_token_paths.py and the system check authcore.E001 compare this
# against the Taiga source code: a new call site fails the deployment.
TOKEN_ISSUE_ALLOWLIST = {
    # file (relative to the taiga package) : reason
    "auth/services.py::login": "type=normal -> 403 in this middleware",
    "auth/services.py::make_auth_response_data": "definition; callers see below",
    "auth/api.py::_public_register": "register -> 403 in this middleware",
    "auth/api.py::_private_register": "register -> 403 in this middleware",
    "auth/services.py::refresh_token": "refresh -> policy check in this middleware",
}

RECOVERY_OK_MODES = ("local_mfa", "breakglass")


def _json(status, detail, code=None):
    body = {"_error_message": detail, "detail": detail}
    if code:
        body["code"] = code
    return JsonResponse(body, status=status)


def _json_body(request):
    ctype = request.META.get("CONTENT_TYPE", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        return None
    try:
        data = json.loads(request.body or b"{}")
    except (ValueError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


class AuthPolicyMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        # runs before Django's LocaleMiddleware: activate the request language for our messages
        with translation.override(translation.get_language_from_request(request)):
            resp = self.check(request)
        return resp if resp is not None else self.get_response(request)

    def check(self, request):
        path = request.path_info
        method = request.method

        if RE_APP_TOKENS.match(path):
            return _json(404, _("Not found."))

        if RE_ADMIN.match(path):
            if not in_networks(client_ip(request), conf.get("ADMIN_NETWORKS")):
                return _json(404, _("Not found."))
            return None

        if method != "POST":
            return None

        if RE_AUTH.match(path):
            return self._login(request)
        if RE_REGISTER.match(path):
            audit.record("register_blocked", request=request, success=False)
            return _json(403, _("Registration is handled by the auth plugins."), "register_disabled")
        if RE_REFRESH.match(path):
            return self._refresh(request)
        if RE_PW_RECOVERY.match(path):
            return self._password_recovery(request)
        if RE_PW_FROM_RECOVERY.match(path):
            return self._password_from_recovery(request)
        return None

    # --- /api/v1/auth ------------------------------------------------------------
    def _login(self, request):
        from taiga.auth.services import get_auth_plugins
        data = _json_body(request)
        if data is None:
            return _json(400, _("invalid login request"))
        login_type = str(data.get("type", "")).lower()
        if login_type in get_auth_plugins():
            return None  # the plugin checks the policy itself (issue_tokens)
        audit.record("login_blocked", request=request, success=False, method=login_type[:40],
                     user_repr=str(data.get("username", ""))[:255])
        return _json(403, _("This login method is disabled."), "login_type_disabled")

    # --- /api/v1/auth/refresh ----------------------------------------------------
    def _refresh(self, request):
        from django.contrib.auth import get_user_model
        from taiga.auth.exceptions import TokenError
        from taiga.auth.settings import api_settings
        from taiga.auth.tokens import RefreshToken
        from .policy import check_token_claims

        data = _json_body(request)
        if data is None or not isinstance(data.get("refresh"), str):
            return _json(400, _("invalid refresh request"))
        try:
            token = RefreshToken(data["refresh"])
        except TokenError:
            return None  # invalid/expired/denylisted -> the core answers 401
        user = get_user_model().objects.filter(
            **{api_settings.USER_ID_FIELD: token.get(api_settings.USER_ID_CLAIM)}).first()
        reason = "user_not_found" if user is None else check_token_claims(user, token.payload, request)
        if reason:
            try:
                token.denylist()
            except Exception:  # noqa: BLE001 – denylisting is best effort here
                pass
            audit.record("refresh_denied", request=request, user=user, success=False, reason=reason)
            return _json(401, _("Token is invalid or expired"), "token_not_valid")
        return None

    # --- password recovery ---------------------------------------------------------
    def _policy_mode(self, user):
        from .policy import get_policy
        pol = get_policy(user)
        return pol.mode if pol else None

    def _password_recovery(self, request):
        """Only local accounts may reset their password. For everyone else we answer
        exactly like Taiga does for unknown accounts (no hint about the account)."""
        from taiga.base import exceptions as exc
        from taiga.users.services import get_user_by_username_or_email
        data = _json_body(request) or {}
        username = data.get("username")
        if not isinstance(username, str) or not username:
            return None  # the core answers with 400
        try:
            user = get_user_by_username_or_email(username)
        except exc.WrongArguments:
            return None
        if self._policy_mode(user) in RECOVERY_OK_MODES:
            return None
        audit.record("password_recovery_blocked", request=request, user=user, success=False)
        return JsonResponse({"detail": _(
            "If an account exists for the given username or email, "
            "you'll receive an email with a link to set a new password.")}, status=200)

    def _password_from_recovery(self, request):
        from django.contrib.auth import get_user_model
        data = _json_body(request) or {}
        token = data.get("token")
        if not isinstance(token, str) or not token:
            return None
        user = get_user_model().objects.filter(token=token).first()
        if user is None or self._policy_mode(user) in RECOVERY_OK_MODES:
            return None
        audit.record("password_recovery_blocked", request=request, user=user, success=False)
        return _json(400, _("Token is invalid"))
