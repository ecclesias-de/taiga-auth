from django.conf import settings
from django.db import models
from django.utils import timezone

from taiga_contrib_authcore import crypto


class TotpDevice(models.Model):
    """TOTP device. Schema allows several per user, the logic currently uses one confirmed
    (+ at most one pending while re-enrolling)."""
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="totp_devices")
    name = models.CharField(max_length=100, default="Authenticator")
    secret_enc = models.TextField(editable=False)
    confirmed_at = models.DateTimeField(null=True, blank=True)
    last_used_step = models.BigIntegerField(default=0)
    created_at = models.DateTimeField(default=timezone.now)

    def __str__(self):
        return f"{self.user} – {self.name} ({'confirmed' if self.confirmed_at else 'pending'})"

    @property
    def secret(self):
        return crypto.decrypt(self.secret_enc)

    @secret.setter
    def secret(self, value):
        self.secret_enc = crypto.encrypt(value)


class RecoveryCode(models.Model):
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="recovery_codes")
    code_hash = models.CharField(max_length=255)
    used_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)


class MfaThrottle(models.Model):
    """Failed-attempt counter per key ("user:<id>", "ip:<addr>"). In the DB because Taiga's
    cache is not shared between gunicorn workers."""
    key = models.CharField(max_length=100, unique=True)
    failures = models.PositiveIntegerField(default=0)
    lock_count = models.PositiveIntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    updated_at = models.DateTimeField(auto_now=True)
