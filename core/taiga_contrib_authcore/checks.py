"""System check authcore.E001: does taiga-back have new ways to issue tokens?

Scans the installed `taiga` package (AST) for
  - calls to make_auth_response_data(...)
  - RefreshToken/AccessToken: constructor, .for_user(...), .access_token
and compares the call sites ("file::function") with
middleware.TOKEN_ISSUE_ALLOWLIST. Any unknown call site fails `manage.py check`
(and so the container start/deployment), until someone has checked it and
added it to the allowlist.
"""
import ast
import os

from django.core import checks

TOKEN_CLASSES = {"RefreshToken", "AccessToken"}
SKIP_FILES = {"auth/tokens.py"}  # class definitions themselves


def _calls_in(path):
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=path)
    found = []

    def visit(node, func_name):
        for child in ast.iter_child_nodes(node):
            name = func_name
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = child.name
                if child.name == "make_auth_response_data":
                    found.append(name)
            hit = False
            if isinstance(child, ast.Call):
                f = child.func
                if isinstance(f, ast.Name) and (f.id == "make_auth_response_data" or f.id in TOKEN_CLASSES):
                    hit = True
                elif isinstance(f, ast.Attribute) and f.attr == "make_auth_response_data":
                    hit = True
                elif (isinstance(f, ast.Attribute) and f.attr == "for_user"
                      and isinstance(f.value, ast.Name) and f.value.id in TOKEN_CLASSES):
                    hit = True
            elif isinstance(child, ast.Attribute) and child.attr == "access_token":
                hit = True
            if hit:
                found.append(name or "<module>")
            visit(child, name)

    visit(tree, None)
    return found


def find_token_issue_sites(taiga_root=None):
    if taiga_root is None:
        import taiga
        taiga_root = os.path.dirname(taiga.__file__)
    sites = set()
    for dirpath, dirnames, filenames in os.walk(taiga_root):
        dirnames[:] = [d for d in dirnames if d not in ("tests", "migrations", "__pycache__")]
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, taiga_root).replace(os.sep, "/")
            if rel in SKIP_FILES:
                continue
            for func in _calls_in(full):
                sites.add(f"{rel}::{func}")
    return sites


def unknown_token_issue_sites(taiga_root=None):
    from .middleware import TOKEN_ISSUE_ALLOWLIST
    return sorted(find_token_issue_sites(taiga_root) - set(TOKEN_ISSUE_ALLOWLIST))


@checks.register(checks.Tags.security)
def check_token_paths(app_configs=None, **kwargs):
    return [
        checks.Error(
            f"New way to issue tokens in taiga-back: {site}",
            hint="Check whether the AuthPolicyMiddleware covers it; then add it to "
                 "TOKEN_ISSUE_ALLOWLIST (taiga_contrib_authcore/middleware.py).",
            id="authcore.E001",
        )
        for site in unknown_token_issue_sites()
    ]


@checks.register(checks.Tags.security)
def check_settings(app_configs=None, **kwargs):
    from django.conf import settings
    errors = []
    classes = list(settings.REST_FRAMEWORK.get("DEFAULT_AUTHENTICATION_CLASSES", ()))
    if "taiga.external_apps.auth_backends.Token" in classes:
        errors.append(checks.Error("built-in app tokens are active", id="authcore.E002"))
    if "taiga.auth.authentication.JWTAuthentication" in classes:
        errors.append(checks.Error("JWT without policy check is active (use PolicyJWTAuthentication)",
                                   id="authcore.E003"))
    if "taiga.auth.backends.Session" in classes and not settings.DEBUG:
        errors.append(checks.Error("session authentication active in production", id="authcore.E004"))
    if getattr(settings, "PUBLIC_REGISTER_ENABLED", False):
        errors.append(checks.Error("PUBLIC_REGISTER_ENABLED must be False", id="authcore.E005"))
    mw = "taiga_contrib_authcore.middleware.AuthPolicyMiddleware"
    if mw not in settings.MIDDLEWARE:
        errors.append(checks.Error("AuthPolicyMiddleware missing", id="authcore.E006"))
    return errors


@checks.register(checks.Tags.security)
def check_login_methods(app_configs=None, **kwargs):
    from . import registry
    if not registry.methods():
        return [checks.Warning(
            "No login method plugin is installed: nobody can sign in.",
            hint="Add mfa and/or oidcmulti to TAIGA_AUTH_PLUGINS.", id="authcore.W010")]
    return []


@checks.register(checks.Tags.security)
def check_users_without_policy(app_configs=None, **kwargs):
    """authcore.W011: active users without a login policy cannot sign in (reason no_policy).
    Typical after the first deployment, before `manage.py authcore_rollout`."""
    from django.contrib.auth import get_user_model
    from .models import UserAuthPolicy
    try:
        n = (get_user_model().objects.filter(is_active=True, is_system=False)
             .exclude(pk__in=UserAuthPolicy.objects.values("user_id")).count())
    except Exception:  # no database / not migrated yet (e.g. check in CI): never break `check`
        return []
    if n:
        return [checks.Warning(
            f"{n} active user(s) without a login policy: they cannot sign in.",
            hint="Run `manage.py authcore_rollout --dry-run`, then `manage.py authcore_rollout` "
                 "(docs/operations.md, rollout).", id="authcore.W011")]
    return []


@checks.register(checks.Tags.security)
def check_username_prefixes(app_configs=None, **kwargs):
    """authcore.W012: with several IdPs, new accounts of different IdPs could get the same
    username pattern (jdoe vs. jdoe-1a2b): at most one IdP should be without a prefix."""
    from .models import IdentityProvider
    try:
        without = list(IdentityProvider.objects.filter(enabled=True, username_prefix="")
                       .values_list("slug", flat=True))
    except Exception:  # no database / not migrated yet
        return []
    if len(without) > 1:
        return [checks.Warning(
            f"{len(without)} enabled IdPs without username prefix: {', '.join(without)}",
            hint="Set IdentityProvider.username_prefix (e.g. 'partner-') for all but at most one IdP.",
            id="authcore.W012")]
    return []
