import hashlib
import hmac
import secrets
import string

from django.conf import settings
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

PREFIX = "tgat_"
_ALPHABET = string.ascii_lowercase + string.digits


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


NAME_RE = r"^[a-z0-9][a-z0-9-]{0,29}$"


class AgentTwin(models.Model):
    """Taiga user "First Last (Agent: <name>)" with mode=service, belongs to a human (owner).
    It joins the owner's projects automatically with the project's default agent role
    (agents.py). Its effective rights never exceed the owner's (role subset rule)."""
    MAIL_DEFAULT, MAIL_OFF, MAIL_OWNER, MAIL_CUSTOM = "", "off", "owner", "custom"
    MAIL_CHOICES = ((MAIL_DEFAULT, "default (TAIGA_AUTH_AGENT_MAIL)"), (MAIL_OFF, "no mails"),
                    (MAIL_OWNER, "plus address of the owner"), (MAIL_CUSTOM, "own address"))

    twin = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_twin_of")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_twins")
    name = models.CharField(max_length=30, validators=[RegexValidator(NAME_RE)],
                            help_text="short name, e.g. ci or assistant (part of the username)")
    act_id = models.CharField(max_length=255, blank=True, default="",
                              help_text="agent identifier in exchanged IdP tokens (act.sub); empty = none")
    mail_mode = models.CharField(max_length=10, blank=True, default=MAIL_DEFAULT, choices=MAIL_CHOICES)
    active = models.BooleanField(default=True, help_text="False = deactivated by the owner (history stays)")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["owner", "name"], name="agenttwin_owner_name")]
        ordering = ("owner_id", "id")

    def __str__(self):
        return f"{self.twin} (for {self.owner})"


class ProjectAgentSettings(models.Model):
    """Per project: the role new twins get (the project admin restricts agents via this role)."""
    project = models.OneToOneField("projects.Project", on_delete=models.CASCADE, related_name="agent_settings")
    default_role = models.ForeignKey("users.Role", null=True, blank=True, on_delete=models.SET_NULL,
                                     related_name="+")


class TwinProjectState(models.Model):
    """Twin not (or no longer) a member of a project, although its owner is:
    excluded  - removed explicitly by a project admin (not added again automatically)
    suspended - its role would allow more than the owner's role (subset rule); role_id remembers
                the role to restore once the rule holds again"""
    EXCLUDED, SUSPENDED = "excluded", "suspended"
    project = models.ForeignKey("projects.Project", on_delete=models.CASCADE, related_name="+")
    twin = models.ForeignKey(AgentTwin, on_delete=models.CASCADE, related_name="project_states")
    state = models.CharField(max_length=10, choices=((EXCLUDED, EXCLUDED), (SUSPENDED, SUSPENDED)))
    role = models.ForeignKey("users.Role", null=True, blank=True, on_delete=models.SET_NULL, related_name="+")
    changed_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["project", "twin"], name="twinprojectstate_unique")]


class AccessToken(models.Model):
    SCOPE_READ = "read"
    SCOPE_WRITE = "write"
    SCOPES = (SCOPE_READ, SCOPE_WRITE)

    ACTOR_HUMAN, ACTOR_AGENT = "human", "agent"

    # the human the token belongs to; who acts is decided per request (X-Taiga-Actor)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_tokens")
    allow_human = models.BooleanField(default=True, help_text="may act as the human")
    twin = models.ForeignKey(AgentTwin, null=True, blank=True, on_delete=models.CASCADE, related_name="tokens",
                             help_text="may act as this twin of the human")
    # without X-Taiga-Actor header: always the agent if the token has a twin (default_actor_for);
    # stored for the admin/audit, authentication derives it from `twin` (migration 0005)
    default_actor = models.CharField(max_length=10, default=ACTOR_HUMAN,
                                     choices=((ACTOR_HUMAN, ACTOR_HUMAN), (ACTOR_AGENT, ACTOR_AGENT)),
                                     help_text="without X-Taiga-Actor header")
    name = models.CharField(max_length=100)
    prefix = models.CharField(max_length=8, unique=True)
    secret_hash = models.CharField(max_length=64)
    scopes = models.JSONField(default=list)
    allowed_paths = models.JSONField(null=True, blank=True,
                                     help_text="optional prefix list (narrows the default allowlist)")
    allowed_project_ids = models.JSONField(null=True, blank=True,
                                           help_text="optional, best effort (see authentication.py)")
    expires_at = models.DateTimeField()
    last_used_at = models.DateTimeField(null=True, blank=True)
    last_used_ip = models.GenericIPAddressField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL, related_name="+")
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL,
                                   related_name="+")

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return f"{PREFIX}{self.prefix}… {self.name} ({self.user})"

    @property
    def actors(self):
        return ([self.ACTOR_HUMAN] if self.allow_human else []) + ([self.ACTOR_AGENT] if self.twin_id else [])

    @classmethod
    def default_actor_for(cls, twin):
        return cls.ACTOR_AGENT if twin is not None else cls.ACTOR_HUMAN

    @property
    def is_active(self):
        return self.revoked_at is None and self.expires_at > timezone.now()

    @classmethod
    def generate(cls, **fields):
        """Creates a token. Returns (instance, plaintext). The plaintext is shown only once."""
        while True:
            prefix = "".join(secrets.choice(_ALPHABET) for _ in range(8))
            if not cls.objects.filter(prefix=prefix).exists():
                break
        secret = secrets.token_urlsafe(32)  # 256 bits
        obj = cls.objects.create(prefix=prefix, secret_hash=hash_secret(secret), **fields)
        return obj, f"{PREFIX}{prefix}_{secret}"

    def check_secret(self, secret: str) -> bool:
        return hmac.compare_digest(self.secret_hash, hash_secret(secret))
