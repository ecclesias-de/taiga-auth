"""Lab/bootstrap only: sets the TOTP secret for a user (e.g. breakglass admin)."""
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from taiga_contrib_authcore import audit, conf
from taiga_contrib_mfa import totp
from taiga_contrib_mfa.models import TotpDevice


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("username")
        parser.add_argument("secret")

    def handle(self, *args, username, secret, **opts):
        if not conf.get("LAB"):
            raise CommandError("only allowed with TAIGA_AUTH_LAB=True")
        user = get_user_model().objects.get(username=username)
        totp.reset_user(user)
        dev = TotpDevice(user=user, name="lab", confirmed_at=timezone.now())
        dev.secret = secret
        dev.save()
        audit.record("totp_enrolled", user=user, by="mfa_lab_enroll")
        self.stdout.write(f"TOTP set for {username}")
