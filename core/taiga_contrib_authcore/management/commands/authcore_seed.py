"""Creates/updates IdPs and policies from a JSON file (idempotent).

{
  "idps": [{"slug": "tine-a", "label": "...", "issuer": "...", "client_id": "taiga",
            "client_secret_env": "TINE_A_RP_SECRET", "email_domains": ["intern.test"],
            "mfa_policy": "trust_contract", "email_trusted": true, ...}],
  "policies": [{"username": "admin", "mode": "breakglass"},
               {"username": "alice", "mode": "idp", "idp": "tine-a", "allow_local": false}]
}
Client secrets ONLY from environment variables (client_secret_env), never in the file.
"""
import json
import os

from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from taiga_contrib_authcore.models import IdentityProvider
from taiga_contrib_authcore.policy import set_policy

IDP_FIELDS = ("label", "logo_url", "issuer", "client_id", "scopes", "email_domains", "mfa_policy",
              "mfa_amr_any", "mfa_acr_values", "email_trusted", "allow_auto_provision", "username_prefix",
              "enabled")


class Command(BaseCommand):
    help = "Create IdPs and login policies from JSON (idempotent)"

    def add_arguments(self, parser):
        parser.add_argument("file")

    def handle(self, *args, file, **opts):
        with open(file, encoding="utf-8") as fh:
            spec = json.load(fh)
        for item in spec.get("idps", []):
            idp, created = IdentityProvider.objects.get_or_create(
                slug=item["slug"], defaults={k: item[k] for k in IDP_FIELDS if k in item})
            for k in IDP_FIELDS:
                if k in item:
                    setattr(idp, k, item[k])
            env = item.get("client_secret_env")
            if env:
                if env not in os.environ:
                    raise CommandError(f"environment variable {env} is missing")
                idp.client_secret = os.environ[env]
            idp.full_clean()
            idp.save()
            self.stdout.write(f"idp {idp.slug}: {'created' if created else 'updated'}")
        User = get_user_model()
        for item in spec.get("policies", []):
            try:
                user = User.objects.get(username=item["username"])
            except User.DoesNotExist:
                raise CommandError(f"user {item['username']} does not exist")
            idp = IdentityProvider.objects.get(slug=item["idp"]) if item.get("idp") else None
            set_policy(user, item["mode"], idp, allow_local=item.get("allow_local"))
            self.stdout.write(f"policy {user.username}: {item['mode']}" + (" +local" if item.get("allow_local") else ""))
