"""MFA ticket: signed, valid for 5 min, bound to user, client IP and password hash.
Proves "password was correct" (or "account was just registered") – no JWT."""
from django.contrib.auth import get_user_model
from django.core import signing
from django.utils.crypto import salted_hmac

from taiga_contrib_authcore import conf
from taiga_contrib_authcore.netutil import client_ip

SALT = "taiga-auth.mfa-ticket"
STAGES = ("verify", "enroll")


class TicketInvalid(Exception):
    pass


def _pw_binding(user):
    return salted_hmac(SALT, user.password or "-").hexdigest()[:16]


def make(user, request, stage):
    assert stage in STAGES
    return signing.dumps({"u": user.pk, "ip": client_ip(request), "s": stage, "p": _pw_binding(user)},
                         salt=SALT, compress=True)


def load(token, request, stages=STAGES):
    if not isinstance(token, str) or not token:
        raise TicketInvalid("missing")
    try:
        data = signing.loads(token, salt=SALT, max_age=conf.get("MFA_TICKET_SECONDS"))
    except signing.SignatureExpired:
        raise TicketInvalid("expired")
    except signing.BadSignature:
        raise TicketInvalid("bad_signature")
    if data.get("s") not in stages:
        raise TicketInvalid("wrong_stage")
    if data.get("ip") != client_ip(request):
        raise TicketInvalid("ip_mismatch")
    user = get_user_model().objects.filter(pk=data.get("u")).first()
    if user is None or data.get("p") != _pw_binding(user):
        raise TicketInvalid("user_changed")
    return user, data["s"]
