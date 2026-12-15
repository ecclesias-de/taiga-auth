"""Login type `local_mfa` (POST /api/v1/auth), two-step:

1. {type:"local_mfa", username, password}        -> {mfa_ticket, next:"verify"|"enroll"}  (no JWT)
2. {type:"local_mfa", mfa_ticket, code | recovery_code} -> JWT (via authcore.issue_tokens)

Errors are deliberately uniform ("invalid credentials"), regardless of whether the account
does not exist, the password is wrong, or the policy allows a different login method.
"""
from django.contrib.auth.hashers import check_password, make_password
from django.utils.translation import gettext as _

from taiga.base import exceptions as exc
from taiga.users.services import get_user_by_username_or_email
from taiga_contrib_authcore import audit
from taiga_contrib_authcore.issue import issue_tokens
from taiga_contrib_authcore.netutil import client_ip
from taiga_contrib_authcore.policy import PolicyDenied, assert_can_issue

from . import throttle, tickets, totp

METHOD = "local_mfa"
_DUMMY_HASH = make_password("timing-equalizer")


def _invalid():
    return exc.WrongArguments(_("Invalid credentials."))


def local_mfa_login(request):
    data = request.DATA
    if data.get("mfa_ticket"):
        return _step_verify(request, data)
    return _step_password(request, data)


def _step_password(request, data):
    if data.get("invitation_token"):
        # The core would accept the invitation right after the plugin call (needs 'id' from the
        # response). It is only allowed in the final step, after MFA.
        raise exc.BadRequest(_("invitation_token is only allowed together with mfa_ticket"))
    username, password = data.get("username"), data.get("password")
    if not isinstance(username, str) or not isinstance(password, str) or not username or not password:
        raise _invalid()
    ip = client_ip(request)
    throttle.assert_not_locked(throttle.keys(ip=ip))
    try:
        user = get_user_by_username_or_email(username)
    except exc.WrongArguments:
        user = None
    if user is not None:
        throttle.assert_not_locked(throttle.keys(user=user))
    if user is not None:
        pw_ok = user.check_password(password)
    else:
        check_password(password, _DUMMY_HASH)  # same runtime as for existing accounts
        pw_ok = False
    if not pw_ok:
        throttle.fail(throttle.keys(user=user, ip=ip))
        audit.record("login_failed", request=request, user=user, success=False, method=METHOD,
                     user_repr=username[:255], reason="password")
        raise _invalid()
    try:
        assert_can_issue(user, METHOD, request)
    except PolicyDenied as e:
        audit.record("login_denied", request=request, user=user, success=False, method=METHOD, reason=e.reason)
        raise _invalid()
    nxt = "verify" if totp.confirmed_device(user) else "enroll"
    audit.record("password_ok", request=request, user=user, method=METHOD, next=nxt)
    return {"mfa_ticket": tickets.make(user, request, nxt), "next": nxt}


def _step_verify(request, data):
    try:
        user, _stage = tickets.load(data.get("mfa_ticket"), request, stages=("verify",))
    except tickets.TicketInvalid as e:
        audit.record("mfa_ticket_invalid", request=request, success=False, method=METHOD, reason=str(e))
        raise exc.WrongArguments(_("Login expired, please sign in again."))
    ip = client_ip(request)
    keys = throttle.keys(user=user, ip=ip)
    throttle.assert_not_locked(keys)
    device = totp.confirmed_device(user)
    if device is None:
        raise exc.WrongArguments(_("Login expired, please sign in again."))
    factor = None
    if data.get("code"):
        factor = "totp" if totp.verify(device, data["code"]) else None
    elif data.get("recovery_code"):
        factor = "recovery_code" if totp.use_recovery_code(user, data["recovery_code"]) else None
    if factor is None:
        locked = throttle.fail(keys)
        audit.record("mfa_failed", request=request, user=user, success=False, method=METHOD)
        if locked:
            audit.record("mfa_locked", request=request, user=user, success=False, method=METHOD)
        raise exc.WrongArguments(_("Invalid code."))
    throttle.success(keys)
    try:
        return issue_tokens(user, method=METHOD, request=request, extra_audit={"factor": factor})
    except PolicyDenied as e:
        audit.record("login_denied", request=request, user=user, success=False, method=METHOD, reason=e.reason)
        raise _invalid()
