"""Data model of the login policy.

Deviation from the concept: `IdentityProvider` and `ExternalIdentity` live here in the core
(not in oidcmulti). `UserAuthPolicy.idp` points to IdentityProvider, and the refresh check in
the core has to see the IdP assignment. Otherwise core <-> oidcmulti would depend on each other
circularly. The OIDC *flows* are entirely in oidcmulti.
"""
from django.conf import settings
from django.core.exceptions import ValidationError
from django.core.validators import RegexValidator
from django.db import models
from django.utils import timezone

from . import crypto


class IdentityProvider(models.Model):
    MFA_REQUIRE_CLAIM = "require_claim"
    MFA_TRUST_CONTRACT = "trust_contract"
    MFA_POLICIES = [
        (MFA_REQUIRE_CLAIM, "require_claim – ID token must prove MFA (amr/acr)"),
        (MFA_TRUST_CONTRACT, "trust_contract – ⚠ MFA is only contractually assured, not checked"),
    ]

    slug = models.SlugField(max_length=50, unique=True)
    label = models.CharField(max_length=100)
    logo_url = models.URLField(blank=True, default="")
    issuer = models.CharField(max_length=255, unique=True,
                              help_text="exactly as in the discovery document (no trailing slash added)")
    client_id = models.CharField(max_length=255)
    client_secret_enc = models.TextField(blank=True, default="", editable=False)
    scopes = models.CharField(max_length=255, default="openid email profile")
    email_domains = models.JSONField(default=list, blank=True,
                                     help_text='e.g. ["intern.test"] – home-realm discovery and invitations')
    mfa_policy = models.CharField(max_length=20, choices=MFA_POLICIES, default=MFA_REQUIRE_CLAIM)
    mfa_amr_any = models.JSONField(default=list, blank=True, help_text='e.g. ["mfa","otp","hwk","swk"]')
    mfa_acr_values = models.JSONField(default=list, blank=True)
    email_trusted = models.BooleanField(
        default=False,
        help_text="⚠ a missing email_verified counts as verified (IdP manages emails itself). "
                  "An email_verified=false that is actually sent is still rejected.")
    allow_auto_provision = models.BooleanField(default=False)
    username_prefix = models.CharField(
        max_length=30, blank=True, default="",
        validators=[RegexValidator(r"^[A-Za-z0-9_.-]*$", "letters, digits, _ . - only")],
        help_text="prefix for usernames of accounts created via this IdP (e.g. 'partner-'). "
                  "Recommended as soon as there is more than one IdP. Existing accounts keep their username.")
    enabled = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("slug",)

    def __str__(self):
        return f"{self.label} ({self.slug})"

    @property
    def client_secret(self) -> str:
        return crypto.decrypt(self.client_secret_enc) if self.client_secret_enc else ""

    @client_secret.setter
    def client_secret(self, value: str):
        self.client_secret_enc = crypto.encrypt(value) if value else ""

    def matches_email_domain(self, email: str) -> bool:
        domain = (email or "").rsplit("@", 1)[-1].lower()
        return bool(domain) and domain in [d.lower() for d in (self.email_domains or [])]


class ExternalIdentity(models.Model):
    """(idp, sub) -> user. The ONLY basis for assigning OIDC logins."""
    idp = models.ForeignKey(IdentityProvider, on_delete=models.PROTECT, related_name="identities")
    sub = models.CharField(max_length=255)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="external_identities")
    email_at_link = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    last_login_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        unique_together = (("idp", "sub"), ("idp", "user"))

    def __str__(self):
        return f"{self.idp.slug}:{self.sub} -> {self.user}"


class UserAuthPolicy(models.Model):
    MODE_IDP = "idp"
    MODE_LOCAL_MFA = "local_mfa"
    MODE_SERVICE = "service"
    MODE_BREAKGLASS = "breakglass"
    MODES = [
        (MODE_IDP, "idp – login via the assigned IdP (password + TOTP only with allow_local)"),
        (MODE_LOCAL_MFA, "local_mfa – password + TOTP"),
        (MODE_SERVICE, "service – no interactive login, only agent tokens"),
        (MODE_BREAKGLASS, "breakglass – password + TOTP, only from configured networks"),
    ]

    user = models.OneToOneField(settings.AUTH_USER_MODEL, on_delete=models.CASCADE,
                                primary_key=True, related_name="auth_policy")
    mode = models.CharField(max_length=20, choices=MODES)
    idp = models.ForeignKey(IdentityProvider, null=True, blank=True, on_delete=models.PROTECT)
    allow_local = models.BooleanField(
        default=False,
        help_text="mode=idp only: also allow password + TOTP. The login mask still sends the user to the "
                  "IdP; the local login is offered via a small link.")
    # Increased on every change -> all JWTs issued before become invalid (claim "tep").
    token_epoch = models.PositiveIntegerField(default=1)
    updated_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                                   on_delete=models.SET_NULL, related_name="+")
    updated_at = models.DateTimeField(default=timezone.now)

    class Meta:
        verbose_name_plural = "user auth policies"

    def __str__(self):
        return (f"{self.user}: {self.mode}" + (f" ({self.idp.slug})" if self.idp_id else "")
                + (" +local" if self.allow_local else ""))

    def clean(self):
        if self.mode == self.MODE_IDP and not self.idp_id:
            raise ValidationError({"idp": "mode=idp requires an IdP"})
        if self.mode != self.MODE_IDP and self.idp_id:
            raise ValidationError({"idp": "an IdP is only allowed with mode=idp"})
        if self.mode != self.MODE_IDP and self.allow_local:
            raise ValidationError({"allow_local": "only for mode=idp (other modes are local anyway)"})


class AuthEvent(models.Model):
    created_at = models.DateTimeField(default=timezone.now, db_index=True)
    event = models.CharField(max_length=40, db_index=True)
    success = models.BooleanField(default=True)
    user = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True,
                             on_delete=models.SET_NULL, related_name="+")
    user_repr = models.CharField(max_length=255, blank=True, default="")
    method = models.CharField(max_length=40, blank=True, default="")
    idp_slug = models.CharField(max_length=50, blank=True, default="")
    ip = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=400, blank=True, default="")
    data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ("-created_at",)

    def __str__(self):
        return f"{self.created_at:%Y-%m-%d %H:%M:%S} {self.event} {self.user_repr}"
