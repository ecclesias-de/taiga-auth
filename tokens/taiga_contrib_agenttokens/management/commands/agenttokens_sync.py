from django.core.management.base import BaseCommand

from taiga_contrib_agenttokens import agents
from taiga_contrib_agenttokens.models import AgentTwin, TwinProjectState


class Command(BaseCommand):
    help = ("Agents: create the agent role in every project, bring twin accounts and memberships in line "
            "(run after switching TAIGA_AUTH_AGENTS on or off)")

    def handle(self, *args, **opts):
        agents.sync_all()
        self.stdout.write(
            f"agents {'on' if agents.enabled() else 'off'}: {AgentTwin.objects.filter(active=True).count()} twins, "
            f"{TwinProjectState.objects.filter(state=TwinProjectState.SUSPENDED).count()} suspended, "
            f"{TwinProjectState.objects.filter(state=TwinProjectState.EXCLUDED).count()} excluded memberships")
