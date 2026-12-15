"""Exports the audit log as JSON lines (stdout), e.g. for the central log."""
import json
from datetime import timedelta

from django.core.management.base import BaseCommand
from django.utils import timezone

from taiga_contrib_authcore.audit import as_dict
from taiga_contrib_authcore.models import AuthEvent


class Command(BaseCommand):
    def add_arguments(self, parser):
        parser.add_argument("--hours", type=int, default=24)

    def handle(self, *args, hours, **opts):
        since = timezone.now() - timedelta(hours=hours)
        for ev in AuthEvent.objects.filter(created_at__gte=since).order_by("created_at").iterator():
            self.stdout.write(json.dumps(as_dict(ev), ensure_ascii=False))
