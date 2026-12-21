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
    "TOKEN_MAX_DAYS": 90,            # access tokens (human)
    # --- agents (agenttokens plugin) ---
    "AGENTS": False,                 # agent twins on/off
    "AGENT_NETWORKS": [],            # agent requests (twin, or human via an agent) only from here (gateway)
    "TOKEN_NETWORKS": [],            # human token requests only from here; empty = everywhere
    "AGENT_TOKEN_MAX_DAYS": 30,      # tgat tokens that may act as a twin
    "AGENT_STATIC_TOKENS": True,     # mode A: tgat tokens for twins
    "AGENT_MAX_TWINS": 5,            # per human
    "AGENT_ROLE_NAME": "Agent",
    "AGENT_ROLE_PERMISSIONS": [
        "view_project", "view_milestones", "view_epics", "view_us", "view_tasks", "view_issues",
        "view_wiki_pages", "view_wiki_links",
        "add_us", "modify_us", "comment_us",  # no epic writes: epics and story links are set by people
        "add_task", "modify_task", "comment_task", "add_issue", "modify_issue", "comment_issue",
        "add_wiki_page", "modify_wiki_page", "comment_wiki_page",
    ],
    "AGENT_MAIL": "off",             # off | owner (plus address of the human) | custom (address per twin)
    "AGENT_MAIL_TEMPLATE": "{local}+agent-{name}@{domain}",
    # mode B: access tokens issued by an IdP (RFC 8693 token exchange, `act` claim)
    "EXCHANGE_IDPS": [],             # IdP slugs whose access tokens are accepted
    "EXCHANGE_AUDIENCE": "",         # required `aud` (e.g. the Taiga URL)
    "EXCHANGE_SCOPE_READ": "taiga:read",
    "EXCHANGE_SCOPE_WRITE": "taiga:write",
    "EXCHANGE_AUTO_CREATE_TWINS": True,  # unknown act.sub -> create a twin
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
