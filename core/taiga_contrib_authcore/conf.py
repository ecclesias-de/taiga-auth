"""Settings of the auth plugins with defaults. Override via settings.TAIGA_AUTH = {...}."""
from django.conf import settings

DEFAULTS = {
    # Fernet keys (urlsafe base64). The first one encrypts; all decrypt (rotation via MultiFernet).
    "ENC_KEYS": [],
    # IP networks for breakglass logins and /admin/
    "BREAKGLASS_NETWORKS": [],
    "ADMIN_NETWORKS": None,          # None = BREAKGLASS_NETWORKS
    # Proxies whose X-Forwarded-For is trusted (gateway). Empty = REMOTE_ADDR only.
    "TRUSTED_PROXIES": [],
    "FRESH_AUTH_SECONDS": 600,       # "fresh proof" for creating agent tokens
    "MFA_TICKET_SECONDS": 300,
    "MFA_MAX_FAILURES": 5,
    "MFA_LOCK_SECONDS": 300,         # doubles with each further lock (backoff), max 24 h
    "OIDC_CODE_SECONDS": 60,
    "OIDC_LEEWAY_SECONDS": 60,
    "OIDC_STATE_SECONDS": 600,
    "AGENT_TOKEN_MAX_DAYS": 90,
    "PASSWORD_MIN_LENGTH": 12,
    # issuer in the TOTP QR code (shown in authenticator apps). None = "Taiga (<front domain>)",
    # so that several Taiga instances can be told apart
    "TOTP_ISSUER": None,
    "AUDIT_STDOUT": True,
    "LAB": False,                    # lab only: allows http issuers
}


def get(name):
    user = getattr(settings, "TAIGA_AUTH", {}) or {}
    if name == "ADMIN_NETWORKS" and user.get(name) is None:
        return get("BREAKGLASS_NETWORKS")
    if name in user:
        return user[name]
    return DEFAULTS[name]
