"""Assign the existing accounts of an IdP's email domains to that IdP (mode=idp, "pre-assignment").
Happens automatically when an IdP is saved (oidcmulti) and in authcore_rollout; this command is for
checking (dry-run without --apply) and for breakglass accounts (--include-breakglass)."""
from django.core.management.base import BaseCommand

from taiga_contrib_authcore import assign
from taiga_contrib_authcore.models import IdentityProvider


class Command(BaseCommand):
    help = "Assign the accounts of an IdP's email domains to that IdP (mode=idp)"

    def add_arguments(self, parser):
        parser.add_argument("--idp", required=True)
        parser.add_argument("--apply", action="store_true")
        parser.add_argument("--include-breakglass", action="store_true")

    def handle(self, *args, idp, apply, include_breakglass, **opts):
        idp_obj = IdentityProvider.objects.get(slug=idp)
        for u, reason in assign.candidates(idp_obj, include_breakglass):
            pol = getattr(u, "auth_policy", None)
            if reason:
                self.stdout.write(f"skip {u.username} <{u.email}>: {reason}")
            else:
                self.stdout.write(f"{u.username} <{u.email}>: {getattr(pol, 'mode', None)} -> idp:{idp}")
        done = assign.assign_domain_users(idp_obj, apply=apply, include_breakglass=include_breakglass)
        self.stdout.write(self.style.SUCCESS(f"{'' if apply else '[dry-run] '}{len(done)} users"))
