"""Endpoints under /api/v1/auth-ext/mfa/."""
from django.db import transaction
from django.utils.translation import gettext as _

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView
from taiga.auth.services import private_register_for_new_user
from taiga.projects.services.invitations import accept_invitation_by_existing_user, get_membership_by_token
from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.issue import issue_tokens
from taiga_contrib_authcore.models import IdentityProvider, UserAuthPolicy
from taiga_contrib_authcore.netutil import client_ip
from taiga_contrib_authcore.policy import PolicyDenied, get_policy, set_policy

from . import throttle, tickets, totp

LOCAL_MODES = (UserAuthPolicy.MODE_LOCAL_MFA, UserAuthPolicy.MODE_BREAKGLASS)


def is_local(pol):
    """Password + TOTP possible: local accounts and IdP accounts with allow_local."""
    return bool(pol and (pol.mode in LOCAL_MODES or (pol.mode == UserAuthPolicy.MODE_IDP and pol.allow_local)))


def _ticket(request, stages):
    try:
        return tickets.load(request.DATA.get("mfa_ticket"), request, stages=stages)
    except tickets.TicketInvalid as e:
        audit.record("mfa_ticket_invalid", request=request, success=False, reason=str(e))
        raise exc.WrongArguments(_("Login expired, please sign in again."))


class EnrollStart(APIView):
    """{mfa_ticket(stage enroll)} -> {secret, otpauth_uri}. Only without a confirmed device."""
    def post(self, request, *args, **kwargs):
        user, _stage = _ticket(request, ("enroll",))
        if totp.confirmed_device(user):
            raise exc.WrongArguments(_("Login expired, please sign in again."))
        _dev, secret = totp.start_enrollment(user)
        return response.Ok({"secret": secret, "otpauth_uri": totp.provisioning_uri(user, secret)})


class EnrollConfirm(APIView):
    """{mfa_ticket, code[, invitation_token]} -> {recovery_codes, auth}.

    Deviation from the concept (step 3 there is a separate POST /auth): after a successful
    confirmation, password + TOTP possession are both proven. Another login would only cost the
    user a wait for the next 30-s code (replay protection). That is why the JWT comes right here."""
    def post(self, request, *args, **kwargs):
        user, _stage = _ticket(request, ("enroll",))
        keys = throttle.keys(user=user, ip=client_ip(request))
        throttle.assert_not_locked(keys)
        if totp.confirmed_device(user) or totp.confirm_enrollment(user, request.DATA.get("code")) is None:
            if throttle.fail(keys):
                audit.record("mfa_locked", request=request, user=user, success=False)
            audit.record("totp_enroll_failed", request=request, user=user, success=False)
            raise exc.WrongArguments(_("Invalid code."))
        throttle.success(keys)
        codes = totp.regenerate_recovery_codes(user)
        audit.record("totp_enrolled", request=request, user=user)
        try:
            auth = issue_tokens(user, method="local_mfa", request=request, extra_audit={"factor": "totp_enroll"})
        except PolicyDenied:
            raise exc.WrongArguments(_("Invalid credentials."))
        body = {"recovery_codes": codes, "auth": auth}
        inv = request.DATA.get("invitation_token")
        if inv:
            # TOTP is already confirmed and the login is valid -> do not lose it because of the invitation
            try:
                with transaction.atomic():
                    accept_invitation_by_existing_user(inv, user.id)
                body["invitation"] = "accepted"
            except (exc.NotFound, exc.IntegrityError):
                body["invitation"] = "invalid"
        return response.Ok(body)


class Register(APIView):
    """Accepting an invitation without an IdP: {invitation_token, username, password, full_name}
    -> creates the user with mode=local_mfa, NO JWT, only {mfa_ticket, next:"enroll"}."""
    def post(self, request, *args, **kwargs):
        d = request.DATA
        token, username = d.get("invitation_token"), d.get("username")
        password, full_name = d.get("password"), d.get("full_name")
        if not all(isinstance(v, str) and v.strip() for v in (token, username, password, full_name)):
            raise exc.WrongArguments(_("All fields are required."))
        if len(password) < conf.get("PASSWORD_MIN_LENGTH"):
            raise exc.WrongArguments(_("Password must be at least %d characters long.")
                                     % conf.get("PASSWORD_MIN_LENGTH"))
        throttle.assert_not_locked(throttle.keys(ip=client_ip(request)))
        with transaction.atomic():
            try:
                membership = get_membership_by_token(token)  # pending, not expired, row lock
            except exc.NotFound:
                throttle.fail(throttle.keys(ip=client_ip(request)))
                raise exc.WrongArguments(_("Invitation is invalid or expired."))
            email = membership.email
            if any(idp.matches_email_domain(email) for idp in IdentityProvider.objects.filter(enabled=True)):
                raise exc.WrongArguments(_("Please accept this invitation with your company login."))
            # email is fixed to the invited address (Taiga's core would accept a different one)
            user = private_register_for_new_user(token=token, username=username.strip(), email=email,
                                                 full_name=full_name.strip(), password=password)
            set_policy(user, UserAuthPolicy.MODE_LOCAL_MFA)
        audit.record("user_registered", request=request, user=user, method="local_mfa",
                     project_id=membership.project_id)
        return response.Created({"mfa_ticket": tickets.make(user, request, "enroll"), "next": "enroll"})


# --- self-service (logged in with JWT) ------------------------------------------
class _Authed(APIView):
    def _local_user(self, request):
        user = request.user
        if not user or not user.is_authenticated:
            raise exc.NotAuthenticated()
        pol = get_policy(user)
        if not is_local(pol):
            raise exc.PermissionDenied(_("Only available for local accounts."))
        return user

    def _require_code(self, request, user):
        keys = throttle.keys(user=user, ip=client_ip(request))
        throttle.assert_not_locked(keys)
        dev = totp.confirmed_device(user)
        if dev is None or not totp.verify(dev, request.DATA.get("code")):
            if throttle.fail(keys):
                audit.record("mfa_locked", request=request, user=user, success=False)
            audit.record("mfa_failed", request=request, user=user, success=False, context="self_service")
            raise exc.WrongArguments(_("Invalid code."))
        throttle.success(keys)


class Me(_Authed):
    def get(self, request, *args, **kwargs):
        user = request.user
        if not user or not user.is_authenticated:
            raise exc.NotAuthenticated()
        pol = get_policy(user)
        dev = totp.confirmed_device(user)
        return response.Ok({
            "mode": pol.mode if pol else None,
            "idp": pol.idp.label if pol and pol.idp_id else None,
            "local": is_local(pol),
            "allow_local": bool(pol and pol.allow_local),
            "enrolled": dev is not None,
            "device": {"name": dev.name, "confirmed_at": dev.confirmed_at} if dev else None,
            "recovery_codes_left": user.recovery_codes.filter(used_at__isnull=True).count(),
        })


class MeDeviceStart(_Authed):
    """Re-enroll a device: requires the current code."""
    def post(self, request, *args, **kwargs):
        user = self._local_user(request)
        self._require_code(request, user)
        _dev, secret = totp.start_enrollment(user)
        return response.Ok({"secret": secret, "otpauth_uri": totp.provisioning_uri(user, secret)})


class MeDeviceConfirm(_Authed):
    def post(self, request, *args, **kwargs):
        user = self._local_user(request)
        keys = throttle.keys(user=user, ip=client_ip(request))
        throttle.assert_not_locked(keys)
        if totp.confirm_enrollment(user, request.DATA.get("code")) is None:
            throttle.fail(keys)
            raise exc.WrongArguments(_("Invalid code."))
        throttle.success(keys)
        audit.record("totp_reenrolled", request=request, user=user)
        return response.Ok({"ok": True})


class MeRecoveryCodes(_Authed):
    def post(self, request, *args, **kwargs):
        user = self._local_user(request)
        self._require_code(request, user)
        codes = totp.regenerate_recovery_codes(user)
        audit.record("recovery_codes_regenerated", request=request, user=user)
        return response.Ok({"recovery_codes": codes})
