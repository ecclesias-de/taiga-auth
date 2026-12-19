"""Agent twins with names, actor selection per token (schema, part 1 of 3)."""
import django.core.validators
import django.db.models.deletion
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
        ("projects", "0069_membership_token_expires_at"),
        ("users", "0034_user_token_expires_at"),
        ("taiga_contrib_agenttokens", "0001_initial"),
    ]

    operations = [
        migrations.AddField("agenttwin", "name", models.CharField(default="", max_length=30, help_text="short name, e.g. ci or assistant (part of the username)", validators=[django.core.validators.RegexValidator("^[a-z0-9][a-z0-9-]{0,29}$")]), preserve_default=False),
        migrations.AddField("agenttwin", "act_id", models.CharField(blank=True, default="", help_text="agent identifier in exchanged IdP tokens (act.sub); empty = none", max_length=255)),
        migrations.AddField("agenttwin", "mail_mode", models.CharField(blank=True, choices=[("", "default (TAIGA_AUTH_AGENT_MAIL)"), ("off", "no mails"), ("owner", "plus address of the owner"), ("custom", "own address")], default="", max_length=10)),
        migrations.AddField("agenttwin", "active", models.BooleanField(default=True, help_text="False = deactivated by the owner (history stays)")),
        migrations.AddField("accesstoken", "allow_human", models.BooleanField(default=True, help_text="may act as the human")),
        migrations.AddField("accesstoken", "twin", models.ForeignKey(blank=True, help_text="may act as this twin of the human", null=True, on_delete=django.db.models.deletion.CASCADE, related_name="tokens", to="taiga_contrib_agenttokens.agenttwin")),
        migrations.AddField("accesstoken", "default_actor", models.CharField(choices=[("human", "human"), ("agent", "agent")], default="human", help_text="without X-Taiga-Actor header", max_length=10)),
    ]
