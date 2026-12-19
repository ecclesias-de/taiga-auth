from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand, CommandError

from taiga_contrib_agenttokens import agents


class Command(BaseCommand):
    help = "Create (or reactivate) the twin '<owner>-agent-<name>'; it joins the owner's projects automatically"

    def add_arguments(self, parser):
        parser.add_argument("owner")
        parser.add_argument("name", nargs="?", default="agent")

    def handle(self, *args, owner, name, **opts):
        owner_u = get_user_model().objects.get(username=owner)
        rel = owner_u.agent_twins.filter(name=name, active=True).first()
        if rel is None:
            try:
                rel = agents.create_twin(owner_u, name)
            except ValueError as e:
                raise CommandError(str(e))
        self.stdout.write(f"{rel.twin.username} ({rel.twin.full_name})")
