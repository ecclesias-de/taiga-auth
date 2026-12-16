"""Re-encrypts all secrets with the first (new) key from TAIGA_AUTH_ENC_KEY.
Procedure: TAIGA_AUTH_ENC_KEY="<new>,<old>" -> deploy -> run this command -> remove <old>."""
from django.apps import apps
from django.core.management.base import BaseCommand
from django.db import transaction

from taiga_contrib_authcore import crypto
from taiga_contrib_authcore.models import IdentityProvider


class Command(BaseCommand):
    @transaction.atomic
    def handle(self, *args, **opts):
        n = 0
        for idp in IdentityProvider.objects.exclude(client_secret_enc=""):
            idp.client_secret_enc = crypto.rotate(idp.client_secret_enc)
            idp.save(update_fields=["client_secret_enc"])
            n += 1
        if apps.is_installed("taiga_contrib_mfa"):
            from taiga_contrib_mfa.models import TotpDevice
            for dev in TotpDevice.objects.all():
                dev.secret_enc = crypto.rotate(dev.secret_enc)
                dev.save(update_fields=["secret_enc"])
                n += 1
        self.stdout.write(self.style.SUCCESS(f"{n} secrets re-encrypted"))
