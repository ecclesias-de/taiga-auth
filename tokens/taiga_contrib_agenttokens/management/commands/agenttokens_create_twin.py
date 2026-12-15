from django.contrib.auth import get_user_model
from django.core.management.base import BaseCommand

from taiga.projects.models import Membership, Project
from taiga_contrib_agenttokens.models import AgentTwin
from taiga_contrib_agenttokens.services import create_twin


class Command(BaseCommand):
    help = "Create a twin 'First Last (Agent)' (mode=service), optionally with membership"

    def add_arguments(self, parser):
        parser.add_argument("owner")
        parser.add_argument("--type", default="")
        parser.add_argument("--project", action="append", default=[], help="project slug (repeatable)")
        parser.add_argument("--role", default="agent", help="role slug in the project")

    def handle(self, *args, owner, type, project, role, **opts):
        owner_u = get_user_model().objects.get(username=owner)
        rel = AgentTwin.objects.filter(owner=owner_u, agent_type=type).first() or create_twin(owner_u, type)
        for slug in project:
            p = Project.objects.get(slug=slug)
            Membership.objects.get_or_create(project=p, user=rel.twin, defaults={
                "role": p.roles.get(slug=role), "email": rel.twin.email})
        self.stdout.write(f"{rel.twin.username} ({rel.twin.full_name})")
