"""Housekeeping (CronJob, e.g. hourly): expired OIDC states/codes, old failed-attempt counters,
expired refresh tokens (Taiga's flushexpiredtokens). The audit log is kept (--audit-days)."""
from datetime import timedelta

from django.apps import apps
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.utils import timezone

from taiga_contrib_authcore.models import AuthEvent


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--audit-days", type=int, default=0, help="0 = keep the audit log")

    def handle(self, *args, audit_days, **opts):
        now = timezone.now()
        out = {}
        if apps.is_installed("taiga_contrib_oidcmulti"):
            from taiga_contrib_oidcmulti.models import OidcLoginState
            out["oidc_states"] = OidcLoginState.objects.filter(created_at__lt=now - timedelta(days=1)).delete()[0]
        if apps.is_installed("taiga_contrib_mfa"):
            from taiga_contrib_mfa.models import MfaThrottle
            out["mfa_throttle"] = MfaThrottle.objects.filter(
                updated_at__lt=now - timedelta(days=2), locked_until__lt=now).delete()[0]
        if audit_days:
            out["audit"] = AuthEvent.objects.filter(created_at__lt=now - timedelta(days=audit_days)).delete()[0]
        call_command("flushexpiredtokens")
        self.stdout.write(f"cleanup: {out}")
