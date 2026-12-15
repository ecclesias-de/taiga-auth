import hashlib

from django.conf import settings
from django.db import models

from taiga_contrib_authcore.models import IdentityProvider


def sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class OidcLoginState(models.Model):
    """A started OIDC flow (state, nonce, PKCE verifier). Single use."""
    state_hash = models.CharField(max_length=64, unique=True)
    idp = models.ForeignKey(IdentityProvider, on_delete=models.CASCADE)
    nonce = models.CharField(max_length=128)
    code_verifier = models.CharField(max_length=128)
    binding_hash = models.CharField(max_length=64)   # hash of the browser cookie (login CSRF protection)
    next_url = models.CharField(max_length=500, blank=True, default="")
    invitation_token = models.CharField(max_length=60, blank=True, default="")
    reauth = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    used_at = models.DateTimeField(null=True, blank=True)


class OidcOneTimeCode(models.Model):
    """Single-use code (60 s) that the frontend exchanges for a Taiga JWT via POST /auth
    {type:"oidc", code}. Bound to the state of the flow and the browser cookie."""
    code_hash = models.CharField(max_length=64, unique=True)
    state = models.OneToOneField(OidcLoginState, on_delete=models.CASCADE)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE)
    idp = models.ForeignKey(IdentityProvider, on_delete=models.CASCADE)
    auth_time = models.BigIntegerField()
    expires_at = models.DateTimeField()
    used_at = models.DateTimeField(null=True, blank=True)
