"""Tokens that may act as a twin act as the twin without X-Taiga-Actor header (decided 2026-12-20):
a forgotten header must never write in the human's name. Existing "both" tokens with default
"human" are switched to "agent". Authentication derives the default from `twin` anyway."""
from django.db import migrations


def forward(apps, schema_editor):
    AccessToken = apps.get_model("taiga_contrib_agenttokens", "AccessToken")
    AccessToken.objects.filter(twin__isnull=False).exclude(default_actor="agent").update(default_actor="agent")


class Migration(migrations.Migration):

    dependencies = [("taiga_contrib_agenttokens", "0004_project_agent_settings")]

    operations = [migrations.RunPython(forward, migrations.RunPython.noop)]
