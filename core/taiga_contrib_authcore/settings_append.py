"""Settings integration. Usage in settings/config.py (via config.append.py):

    from taiga_contrib_authcore.settings_append import apply
    apply(globals())

Environment variables:
    TAIGA_AUTH_ENABLED            True/False (False = Taiga unchanged, for rollback)
    TAIGA_AUTH_PLUGINS            comma list, default "mfa,oidcmulti,agenttokens"
    TAIGA_AUTH_ENC_KEY            Fernet key(s), comma-separated, first = current
    TAIGA_AUTH_BREAKGLASS_NETWORKS, TAIGA_AUTH_ADMIN_NETWORKS, TAIGA_AUTH_TRUSTED_PROXIES
    TAIGA_AUTH_TOTP_ISSUER        issuer in the TOTP QR code, default "Taiga (<front domain>)"
    TAIGA_AUTH_TOKEN_MAX_DAYS     access tokens, default 90
    TAIGA_AUTH_TOKEN_NETWORKS     human token requests only from these networks (default: everywhere)
    TAIGA_AUTH_AGENTS             agent twins on/off (default False)
    TAIGA_AUTH_AGENT_NETWORKS     agent requests only from these networks (the gateway; required with AGENTS)
    TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS, TAIGA_AUTH_AGENT_STATIC_TOKENS, TAIGA_AUTH_AGENT_MAX_TWINS,
    TAIGA_AUTH_AGENT_ROLE_NAME, TAIGA_AUTH_AGENT_MAIL (off|owner|custom), TAIGA_AUTH_AGENT_MAIL_TEMPLATE
    TAIGA_AUTH_EXCHANGE_IDPS      IdP slugs whose exchanged access tokens (act claim) are accepted
    TAIGA_AUTH_EXCHANGE_AUDIENCE, TAIGA_AUTH_EXCHANGE_SCOPE_READ/_WRITE, TAIGA_AUTH_EXCHANGE_AUTO_CREATE_TWINS
    TAIGA_AUTH_ACCESS_MINUTES     default 15
    TAIGA_AUTH_REFRESH_HOURS      default 12
    TAIGA_AUTH_LAB                lab only (http issuers)
"""
import os
from datetime import timedelta

PLUGIN_APPS = {
    "mfa": "taiga_contrib_mfa",
    "oidcmulti": "taiga_contrib_oidcmulti",
    "agenttokens": "taiga_contrib_agenttokens",
}


def _env_bool(name, default):
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


def _env_list(name, default=""):
    return [v.strip() for v in os.getenv(name, default).split(",") if v.strip()]


def apply(g):
    if not _env_bool("TAIGA_AUTH_ENABLED", True):
        return
    plugins = _env_list("TAIGA_AUTH_PLUGINS", "mfa,oidcmulti,agenttokens")

    g["INSTALLED_APPS"] = list(g["INSTALLED_APPS"]) + ["taiga_contrib_authcore"] + [
        PLUGIN_APPS[p] for p in plugins]

    mw = list(g["MIDDLEWARE"])
    mw.insert(1 if mw and "Cors" in mw[0] else 0, "taiga_contrib_authcore.middleware.AuthPolicyMiddleware")
    if "agenttokens" in plugins:
        mw.insert(mw.index("taiga_contrib_authcore.middleware.AuthPolicyMiddleware") + 1,
                  "taiga_contrib_agenttokens.middleware.AgentContextMiddleware")
    g["MIDDLEWARE"] = mw

    debug = g.get("DEBUG", False)
    auth_classes = []
    if "agenttokens" in plugins:
        auth_classes.append("taiga_contrib_agenttokens.authentication.AgentTokenAuthentication")
        auth_classes.append("taiga_contrib_agenttokens.exchange.ExchangedTokenAuthentication")
    auth_classes.append("taiga_contrib_authcore.authentication.PolicyJWTAuthentication")
    if debug and _env_bool("TAIGA_AUTH_ALLOW_SESSION_IN_DEBUG", False):
        auth_classes.append("taiga.auth.backends.Session")
    g["REST_FRAMEWORK"]["DEFAULT_AUTHENTICATION_CLASSES"] = tuple(auth_classes)

    jwt = dict(g.get("SIMPLE_JWT", {}))
    jwt["ACCESS_TOKEN_LIFETIME"] = timedelta(minutes=int(os.getenv("TAIGA_AUTH_ACCESS_MINUTES", "15")))
    jwt["REFRESH_TOKEN_LIFETIME"] = timedelta(hours=int(os.getenv("TAIGA_AUTH_REFRESH_HOURS", "12")))
    jwt["ROTATE_REFRESH_TOKENS"] = True
    jwt["DENYLIST_AFTER_ROTATION"] = True
    g["SIMPLE_JWT"] = jwt

    g["PUBLIC_REGISTER_ENABLED"] = False
    g["ROOT_URLCONF"] = "taiga_contrib_authcore.urls"

    lab = _env_bool("TAIGA_AUTH_LAB", False)
    g["TAIGA_AUTH"] = {
        "ENC_KEYS": _env_list("TAIGA_AUTH_ENC_KEY"),
        "BREAKGLASS_NETWORKS": _env_list("TAIGA_AUTH_BREAKGLASS_NETWORKS"),
        "ADMIN_NETWORKS": _env_list("TAIGA_AUTH_ADMIN_NETWORKS") or None,
        "TRUSTED_PROXIES": _env_list("TAIGA_AUTH_TRUSTED_PROXIES"),
        "TOKEN_MAX_DAYS": int(os.getenv("TAIGA_AUTH_TOKEN_MAX_DAYS", "90")),
        "TOKEN_NETWORKS": _env_list("TAIGA_AUTH_TOKEN_NETWORKS"),
        "AGENTS": _env_bool("TAIGA_AUTH_AGENTS", False),
        "AGENT_NETWORKS": _env_list("TAIGA_AUTH_AGENT_NETWORKS"),
        "AGENT_TOKEN_MAX_DAYS": int(os.getenv("TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS", "30")),
        "AGENT_STATIC_TOKENS": _env_bool("TAIGA_AUTH_AGENT_STATIC_TOKENS", True),
        "AGENT_MAX_TWINS": int(os.getenv("TAIGA_AUTH_AGENT_MAX_TWINS", "5")),
        "AGENT_ROLE_NAME": os.getenv("TAIGA_AUTH_AGENT_ROLE_NAME", "Agent"),
        "AGENT_MAIL": os.getenv("TAIGA_AUTH_AGENT_MAIL", "off"),
        "AGENT_MAIL_TEMPLATE": os.getenv("TAIGA_AUTH_AGENT_MAIL_TEMPLATE", "{local}+agent-{name}@{domain}"),
        "EXCHANGE_IDPS": _env_list("TAIGA_AUTH_EXCHANGE_IDPS"),
        "EXCHANGE_AUDIENCE": os.getenv("TAIGA_AUTH_EXCHANGE_AUDIENCE", ""),
        "EXCHANGE_SCOPE_READ": os.getenv("TAIGA_AUTH_EXCHANGE_SCOPE_READ", "taiga:read"),
        "EXCHANGE_SCOPE_WRITE": os.getenv("TAIGA_AUTH_EXCHANGE_SCOPE_WRITE", "taiga:write"),
        "EXCHANGE_AUTO_CREATE_TWINS": _env_bool("TAIGA_AUTH_EXCHANGE_AUTO_CREATE_TWINS", True),
        "TOTP_ISSUER": os.getenv("TAIGA_AUTH_TOTP_ISSUER") or None,
        "LAB": lab,
        **g.get("TAIGA_AUTH", {}),
    }
    if lab:
        os.environ.setdefault("AUTHLIB_INSECURE_TRANSPORT", "1")

    logging = g.setdefault("LOGGING", {"version": 1, "disable_existing_loggers": False})
    logging.setdefault("handlers", {})["taiga_auth_stdout"] = {
        "class": "logging.StreamHandler", "stream": "ext://sys.stdout", "formatter": "taiga_auth_raw"}
    logging.setdefault("formatters", {})["taiga_auth_raw"] = {"format": "%(message)s"}
    logging.setdefault("loggers", {})["taiga_auth.audit"] = {
        "handlers": ["taiga_auth_stdout"], "level": "INFO", "propagate": False}
