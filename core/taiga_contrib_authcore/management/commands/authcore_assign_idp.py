"""Migration: assign users of an email domain to an IdP (mode=idp, "pre-assignment").
At the first OIDC login the account is linked (email verified + domain matches),
see oidcmulti/flows.py. Without --apply only shows what would happen."""
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from taiga_contrib_authcore.models import ExternalIdentity, IdentityProvider, UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy


class Command(BaseCommand):
    help = "Assign users of an email domain to an IdP (mode=idp)"

    def add_arguments(self, parser):
        parser.add_argument("--domain", required=True)
        parser.add_argument("--idp", required=True)
        parser.add_argument("--apply", action="store_true")
        parser.add_argument("--include-breakglass", action="store_true")

    def handle(self, *args, domain, idp, apply, include_breakglass, **opts):
        idp_obj = IdentityProvider.objects.get(slug=idp)
        users = get_user_model().objects.filter(email__iendswith="@" + domain.lower(), is_system=False)
        n = 0
        for u in users:
            pol = getattr(u, "auth_policy", None)
            if pol and pol.mode == UserAuthPolicy.MODE_SERVICE:
                continue
            if pol and pol.mode == UserAuthPolicy.MODE_BREAKGLASS and not include_breakglass:
                continue
            if pol and pol.mode == UserAuthPolicy.MODE_IDP and pol.idp_id == idp_obj.pk:
                continue
            if ExternalIdentity.objects.filter(user=u).exclude(idp=idp_obj).exists():
                self.stdout.write(f"skip {u.username}: already linked to another IdP")
                continue
            self.stdout.write(f"{u.username} <{u.email}>: {getattr(pol, 'mode', None)} -> idp:{idp}")
            if apply:
                set_policy(u, UserAuthPolicy.MODE_IDP, idp_obj)
            n += 1
        self.stdout.write(self.style.SUCCESS(f"{'' if apply else '[dry-run] '}{n} users"))
