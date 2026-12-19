"""Rollout of the auth plugins (run once, idempotent):

1. Every user without a policy gets a policy:
   - email domain belongs to an enabled IdP (oidcmulti installed) -> `idp` (linked at the first
     SSO login, keeps the username; local login only with allow_local),
   - otherwise `local_mfa` (TOTP setup at the next login),
   - --breakglass <username>... gets `breakglass`.
2. Invalidate all existing Taiga refresh tokens.
   Technically this already happens through the claim requirement (tam/tep) in PolicyJWTAuthentication
   and the refresh middleware: tokens from before the rollout do not carry these claims.
   In addition, every OutstandingToken is denylisted (rotated refresh tokens are NOT in
   OutstandingToken, so this step alone would not be enough).
"""
from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand
from django.db import transaction

from taiga.auth.token_denylist.models import DenylistedToken, OutstandingToken
from taiga_contrib_authcore import assign, audit
from taiga_contrib_authcore.models import UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy


class Command(BaseCommand):
    help = "Assign policies to existing users and invalidate old tokens"

    def add_arguments(self, parser):
        parser.add_argument("--breakglass", nargs="*", default=[])
        parser.add_argument("--dry-run", action="store_true")

    @transaction.atomic
    def handle(self, *args, breakglass, dry_run, **opts):
        User = get_user_model()
        users = User.objects.filter(is_system=False).exclude(
            pk__in=UserAuthPolicy.objects.values("user_id"))
        n_pol = 0
        for user in users:
            idp = None
            if user.username in breakglass:
                mode = UserAuthPolicy.MODE_BREAKGLASS
            elif assign.enabled() and (idp := assign.idp_for_email(user.email)):
                mode = UserAuthPolicy.MODE_IDP
            else:
                mode = UserAuthPolicy.MODE_LOCAL_MFA
            self.stdout.write(f"{user.username}: {mode}" + (f" ({idp.slug})" if idp else ""))
            if not dry_run:
                set_policy(user, mode, idp)
            n_pol += 1
        for username in breakglass:
            user = User.objects.filter(username=username).first()
            if user and not dry_run:
                set_policy(user, UserAuthPolicy.MODE_BREAKGLASS)
        open_tokens = OutstandingToken.objects.exclude(
            pk__in=DenylistedToken.objects.values("token_id"))
        n_tok = open_tokens.count()
        if not dry_run:
            DenylistedToken.objects.bulk_create(
                [DenylistedToken(token=t) for t in open_tokens.iterator()], ignore_conflicts=True)
            audit.record("rollout", policies_created=n_pol, tokens_denylisted=n_tok)
        self.stdout.write(self.style.SUCCESS(
            f"{'[dry-run] ' if dry_run else ''}{n_pol} policies, {n_tok} refresh tokens denylisted"))
        if dry_run:
            transaction.set_rollback(True)
