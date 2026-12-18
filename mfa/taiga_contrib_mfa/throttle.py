"""Lockout after N failed attempts per user and per IP, with backoff (doubling up to 24 h)."""
from datetime import timedelta

from django.db import transaction
from django.utils.translation import gettext as _
from django.utils import timezone

from taiga.base import exceptions as exc
from taiga_contrib_authcore import conf

from .models import MfaThrottle

IP_FACTOR = 4  # per IP 4x as many attempts as per user (several users behind NAT)
FAILURE_WINDOW = timedelta(minutes=15)  # failed attempts only count within this window


def keys(user=None, ip=None):
    out = []
    if user is not None:
        out.append(f"user:{user.pk}")
    if ip:
        out.append(f"ip:{ip}")
    return out


def _limit(key):
    n = conf.get("MFA_MAX_FAILURES")
    return n * IP_FACTOR if key.startswith("ip:") else n


def assert_not_locked(keys_):
    now = timezone.now()
    lock = (MfaThrottle.objects.filter(key__in=keys_, locked_until__gt=now)
            .order_by("-locked_until").first())
    if lock:
        raise exc.Throttled(wait=(lock.locked_until - now).total_seconds(),
                            detail=_("Too many failed attempts. "))


@transaction.atomic
def fail(keys_):
    """Counts a failed attempt. Returns True if a lock was triggered as a result."""
    locked = False
    now = timezone.now()
    for key in keys_:
        row, created = MfaThrottle.objects.select_for_update().get_or_create(key=key)
        if not created and row.updated_at and row.updated_at < now - FAILURE_WINDOW:
            row.failures = 0
        row.failures += 1
        if row.failures >= _limit(key):
            row.lock_count += 1
            seconds = min(conf.get("MFA_LOCK_SECONDS") * 2 ** (row.lock_count - 1), 86400)
            row.locked_until = now + timedelta(seconds=seconds)
            row.failures = 0
            locked = True
        row.save()
    return locked


def success(keys_):
    MfaThrottle.objects.filter(key__in=[k for k in keys_ if k.startswith("user:")]).update(
        failures=0, lock_count=0, locked_until=None)
