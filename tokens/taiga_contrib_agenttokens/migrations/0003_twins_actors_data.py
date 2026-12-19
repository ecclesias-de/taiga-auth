"""Data (part 2 of 3): AgentTwin.agent_type -> name. Tokens that belonged to a twin now belong to
its owner and may only act as that twin (allow_human=False, default_actor=agent).
Separate migration: PostgreSQL refuses ALTER TABLE after row updates in the same transaction."""
import re

from django.db import migrations


def forward(apps, schema_editor):
    AgentTwin = apps.get_model("taiga_contrib_agenttokens", "AgentTwin")
    AccessToken = apps.get_model("taiga_contrib_agenttokens", "AccessToken")
    used = {}
    for rel in AgentTwin.objects.order_by("id"):
        base = re.sub(r"[^a-z0-9-]", "-", (rel.agent_type or "agent").lower()).strip("-")[:26] or "agent"
        name, i = base, 1
        while name in used.setdefault(rel.owner_id, set()):
            i += 1
            name = f"{base}-{i}"
        used[rel.owner_id].add(name)
        rel.name = name
        rel.save(update_fields=["name"])
    for rel in AgentTwin.objects.all():
        AccessToken.objects.filter(user_id=rel.twin_id).update(
            user_id=rel.owner_id, twin_id=rel.id, allow_human=False, default_actor="agent")


class Migration(migrations.Migration):

    dependencies = [("taiga_contrib_agenttokens", "0002_twins_actors")]

    operations = [migrations.RunPython(forward, migrations.RunPython.noop)]
