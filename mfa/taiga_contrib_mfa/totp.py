import secrets
import time

import pyotp
from django.contrib.auth.hashers import check_password, make_password
from django.db import transaction
from django.utils import timezone

from .models import RecoveryCode, TotpDevice

STEP = 30
VALID_WINDOW = 1  # ±1 time step


def new_secret():
    return pyotp.random_base32(length=32)


def issuer():
    """Issuer in the QR code: authenticator apps show it, so it names the instance.
    A colon would split issuer and account in the label (Key URI format) -> replaced."""
    from django.conf import settings
    from taiga_contrib_authcore import conf
    name = conf.get("TOTP_ISSUER")
    if not name:
        domain = (getattr(settings, "SITES", {}).get("front") or {}).get("domain") or ""
        name = f"Taiga ({domain})" if domain else "Taiga"
    return name.replace(":", " ").strip()


def provisioning_uri(user, secret):
    return pyotp.TOTP(secret).provisioning_uri(name=user.email or user.username, issuer_name=issuer())


def _normalize(code):
    return "".join(ch for ch in str(code or "") if ch.isdigit())


@transaction.atomic
def verify(device, code, now=None):
    """Checks the code with ±1 step tolerance and replay protection (last_used_step)."""
    code = _normalize(code)
    if len(code) != 6:
        return False
    device = TotpDevice.objects.select_for_update().get(pk=device.pk)
    totp = pyotp.TOTP(device.secret)
    now = now or time.time()
    current = int(now // STEP)
    for step in range(current - VALID_WINDOW, current + VALID_WINDOW + 1):
        if step <= device.last_used_step:
            continue  # already used (or older than the last used code)
        if secrets.compare_digest(totp.at(step * STEP), code):
            device.last_used_step = step
            device.save(update_fields=["last_used_step"])
            return True
    return False


def confirmed_device(user):
    return TotpDevice.objects.filter(user=user, confirmed_at__isnull=False).order_by("-confirmed_at").first()


def pending_device(user):
    return TotpDevice.objects.filter(user=user, confirmed_at__isnull=True).order_by("-created_at").first()


def start_enrollment(user, name="Authenticator"):
    TotpDevice.objects.filter(user=user, confirmed_at__isnull=True).delete()
    secret = new_secret()
    dev = TotpDevice(user=user, name=name)
    dev.secret = secret
    dev.save()
    return dev, secret


@transaction.atomic
def confirm_enrollment(user, code):
    dev = pending_device(user)
    if dev is None or not verify(dev, code):
        return None
    TotpDevice.objects.filter(user=user, confirmed_at__isnull=False).delete()
    dev.confirmed_at = timezone.now()
    dev.save(update_fields=["confirmed_at"])
    return dev


RECOVERY_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"


def _new_code():
    raw = "".join(secrets.choice(RECOVERY_ALPHABET) for _ in range(10))
    return f"{raw[:5]}-{raw[5:]}"


@transaction.atomic
def regenerate_recovery_codes(user, n=10):
    RecoveryCode.objects.filter(user=user).delete()
    codes = [_new_code() for _ in range(n)]
    RecoveryCode.objects.bulk_create([RecoveryCode(user=user, code_hash=make_password(c)) for c in codes])
    return codes


@transaction.atomic
def use_recovery_code(user, code):
    code = str(code or "").strip().lower()
    if not code:
        return False
    for rc in RecoveryCode.objects.select_for_update().filter(user=user, used_at__isnull=True):
        if check_password(code, rc.code_hash):
            rc.used_at = timezone.now()
            rc.save(update_fields=["used_at"])
            return True
    return False


def reset_user(user):
    TotpDevice.objects.filter(user=user).delete()
    RecoveryCode.objects.filter(user=user).delete()
