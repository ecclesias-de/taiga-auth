import hashlib
import hmac
import secrets
import string

from django.conf import settings
from django.db import models
from django.utils import timezone

PREFIX = "tgat_"
_ALPHABET = string.ascii_lowercase + string.digits


def hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode()).hexdigest()


class AgentTwin(models.Model):
    """Taiga user "First Last (Agent)" with mode=service, belongs to an employee (owner).
    Rights come from the twin's project memberships (role "Agent")."""
    twin = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_twin_of")
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_twins")
    agent_type = models.CharField(max_length=50, blank=True, default="",
                                  help_text="optional, e.g. coding/task-management (see open question 4)")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"{self.twin} (for {self.owner})"


class AccessToken(models.Model):
    SCOPE_READ = "read"
    SCOPE_WRITE = "write"
    SCOPES = (SCOPE_READ, SCOPE_WRITE)

    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="agent_tokens")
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
