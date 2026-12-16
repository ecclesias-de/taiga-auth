"""Runs under every TAIGA_AUTH_PLUGINS combination (unit.sh: plugin matrix).

Checks that authcore works with any subset of the plugins: apps, URLs, resolvers,
admin login, system checks and the discover answer fit the installed plugins.
"""
import json
import os

import pytest
from django.apps import apps
from django.core import checks

from taiga_contrib_authcore import registry
from taiga_contrib_authcore.settings_append import PLUGIN_APPS

from .helpers import make_idp

pytestmark = pytest.mark.django_db

ENABLED = [p.strip() for p in os.getenv("TAIGA_AUTH_PLUGINS", "mfa,oidcmulti,agenttokens").split(",") if p.strip()]


def test_installed_apps_match():
    for name, app in PLUGIN_APPS.items():
        assert apps.is_installed(app) == (name in ENABLED), name


def test_resolvers_match():
    expected = [m for p, m in (("oidcmulti", "idp"), ("mfa", "password")) if p in ENABLED]
    assert registry.methods() == expected


def test_urls_of_missing_plugins_are_gone(client):
    for name, prefix, path in (("mfa", "mfa", "me"), ("oidcmulti", "oidc", "x/start"), ("agenttokens", "tokens", "")):
        status = client.get(f"/api/v1/auth-ext/{prefix}/{path}").status_code
        if name in ENABLED:
            assert status != 404 or name == "oidcmulti", (name, status)  # unknown IdP slug -> 404 is fine
        else:
            assert status == 404, (name, status)


def test_discover_answer(client):
    make_idp("tine-a", email_domains=["intern.test"])
    post = lambda e: client.json.post("/api/v1/auth-ext/core/discover", json.dumps({"email": e})).json()
    assert post("x@intern.test")["method"] == ("idp" if "oidcmulti" in ENABLED else
                                               "password" if "mfa" in ENABLED else "none")
    assert post("x@else.test")["method"] == ("password" if "mfa" in ENABLED else "none")


def test_admin_login_form():
    from django.contrib import admin
    name = type(admin.site.login_form).__name__ if not isinstance(admin.site.login_form, type) \
        else admin.site.login_form.__name__
    assert name == ("MfaAdminAuthenticationForm" if "mfa" in ENABLED else "DisabledAdminAuthenticationForm")


def test_system_checks():
    msgs = checks.run_checks(tags=[checks.Tags.security])
    ids = {m.id for m in msgs if m.id and m.id.startswith("authcore.")}
    assert not {i for i in ids if ".E" in i}, ids
    assert ("authcore.W010" in ids) == (not ({"mfa", "oidcmulti"} & set(ENABLED)))


def test_auth_types_registered(client):
    """type=local_mfa / oidc: without the plugin Taiga answers 400 (unknown type), never a token."""
    for t, plugin in (("local_mfa", "mfa"), ("oidc", "oidcmulti")):
        r = client.json.post("/api/v1/auth", json.dumps({"type": t, "username": "x", "password": "y", "code": "z"}))
        assert "auth_token" not in r.content.decode()
        if plugin not in ENABLED:
            assert r.status_code in (400, 403), (t, r.status_code)
