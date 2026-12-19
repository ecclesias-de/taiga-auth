"""Agent twins (part 3 of 3): drop agent_type, constraints, project agent settings, twin states."""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("projects", "0069_membership_token_expires_at"),
        ("users", "0034_user_token_expires_at"),
        ("taiga_contrib_agenttokens", "0003_twins_actors_data"),
    ]

    operations = [
        migrations.RemoveField("agenttwin", "agent_type"),
        migrations.AlterModelOptions("agenttwin", {"ordering": ("owner_id", "id")}),
        migrations.AddConstraint("agenttwin", models.UniqueConstraint(fields=("owner", "name"), name="agenttwin_owner_name")),
        migrations.CreateModel(
            name="ProjectAgentSettings",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("default_role", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="+", to="users.role")),
                ("project", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="agent_settings", to="projects.project")),
            ],
        ),
        migrations.CreateModel(
            name="TwinProjectState",
            fields=[
                ("id", models.AutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("state", models.CharField(choices=[("excluded", "excluded"), ("suspended", "suspended")], max_length=10)),
                ("changed_at", models.DateTimeField(auto_now=True)),
                ("project", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="+", to="projects.project")),
                ("role", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="+", to="users.role")),
                ("twin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="project_states", to="taiga_contrib_agenttokens.agenttwin")),
            ],
        ),
        migrations.AddConstraint("twinprojectstate", models.UniqueConstraint(fields=("project", "twin"), name="twinprojectstate_unique")),

    ]
