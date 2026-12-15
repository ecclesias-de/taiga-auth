from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from taiga_contrib_authcore import audit
from taiga_contrib_authcore.policy import revoke_all_tokens
from taiga_contrib_mfa import totp


class Command(BaseCommand):
    help = "Reset a user's TOTP (new setup at next login)"

    def add_arguments(self, parser):
        parser.add_argument("username")

    def handle(self, *args, username, **opts):
        user = get_user_model().objects.get(username=username)
        totp.reset_user(user)
        revoke_all_tokens(user, reason="mfa_reset")
        audit.record("totp_reset_admin", user=user, by="manage.py")
        self.stdout.write(f"MFA reset for {username}")
