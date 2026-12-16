"""Login method registry: authcore owns discover/invitation, the plugins answer.

The tests simulate missing plugins by removing their resolvers. The real combinations
(TAIGA_AUTH_PLUGINS subsets) run in unit.sh's plugin matrix (test_plugin_matrix.py).
"""
import json

import pytest

from tests import factories as f
from taiga_contrib_authcore import registry
from taiga_contrib_authcore.policy import set_policy

from .helpers import make_idp

pytestmark = pytest.mark.django_db


@pytest.fixture
def only(monkeypatch):
    def _only(*names):
        missing = set(names) - set(registry._resolvers)
        if missing:
            pytest.skip(f"plugin for {missing} not installed")
        keep = {k: v for k, v in registry._resolvers.items() if k in names}
        monkeypatch.setattr(registry, "_resolvers", keep)
    return _only


def discover(client, email):
    return client.json.post("/api/v1/auth-ext/core/discover", json.dumps({"email": email}))


def test_order_and_first_answer_wins(monkeypatch):
    monkeypatch.setattr(registry, "_resolvers", {})
    registry.register_resolver("b", lambda e, **kw: {"method": "b"}, order=200)
    registry.register_resolver("a", lambda e, **kw: None, order=100)
    assert registry.methods() == ["a", "b"]
    assert registry.resolve("x@y.test") == {"method": "b"}
    registry.unregister_resolver("b")
    assert registry.resolve("x@y.test") == {"method": "none"}


def test_discover_requires_email(client):
    assert discover(client, "nope").status_code == 400


def test_without_any_method_plugin(client, only):
    only()
    make_idp("tine-a", email_domains=["intern.test"])
    assert discover(client, "x@intern.test").json() == {"method": "none"}
    assert discover(client, "x@else.test").json() == {"method": "none"}
    assert client.get("/api/v1/auth-ext/core/methods").json() == {"methods": []}


def test_only_password(client, only):
    only("password")
    make_idp("tine-a", email_domains=["intern.test"])
    assert discover(client, "x@intern.test").json() == {"method": "password"}


def test_only_idp_no_enumeration(client, only):
    only("idp")
    idp = make_idp("tine-a", email_domains=["intern.test"])
    assert discover(client, "x@intern.test").json()["method"] == "idp"
    local = f.UserFactory(email="carla@freelancer.test")
    set_policy(local, "local_mfa")
    # local account and unknown address: same answer
    assert discover(client, "carla@freelancer.test").json() == discover(client, "u@freelancer.test").json() \
        == {"method": "none"}
    ext = f.UserFactory(email="ext@gmail.test")
    set_policy(ext, "idp", idp)
    assert discover(client, "ext@gmail.test").json()["idp"] == "tine-a"


def test_invitation_without_password_plugin(client, only):
    only("idp")
    make_idp("tine-b", email_domains=["partner.test"])
    m1 = f.MembershipFactory(user=None, email="bob@partner.test")
    m2 = f.MembershipFactory(user=None, email="carla@freelancer.test")
    assert client.get(f"/api/v1/auth-ext/core/invitation/{m1.token}").json()["method"] == "idp"
    assert client.get(f"/api/v1/auth-ext/core/invitation/{m2.token}").json() == {"method": "none"}


def test_admin_login_refused_without_mfa_form(client):
    from django.contrib import admin
    from taiga_contrib_authcore.adminlogin import DisabledAdminAuthenticationForm
    user = f.UserFactory(username="root", is_superuser=True, is_staff=True)
    user.set_password("pw-123456789012")
    user.save()
    form = DisabledAdminAuthenticationForm(data={"username": "root", "password": "pw-123456789012"})
    assert not form.is_valid() and "mfa plugin" in str(form.errors)
    assert admin.site.login_form is not None
