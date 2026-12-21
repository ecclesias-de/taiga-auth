import json
import time
from datetime import timedelta

import pyotp
import pytest
from django.utils import timezone

from tests import factories as f
from taiga_contrib_authcore.issue import issue_tokens
from taiga_contrib_authcore.models import AuthEvent, IdentityProvider
from taiga_contrib_authcore.policy import PolicyDenied, assert_can_issue, set_policy
from taiga_contrib_agenttokens.models import AccessToken
from taiga_contrib_agenttokens.services import create_twin
from taiga_contrib_mfa.models import TotpDevice

pytestmark = pytest.mark.django_db
TOKENS = "/api/v1/auth-ext/tokens/"


def rf(ip="127.0.0.1"):
    from django.test import RequestFactory
    return RequestFactory().post("/api/v1/auth", REMOTE_ADDR=ip)


@pytest.fixture
def idp():
    i = IdentityProvider(slug="tine-a", label="Tine A", issuer="https://tine-a.example", client_id="taiga",
                         email_domains=["intern.test"])
    i.client_secret = "x"
    i.save()
    return i


MEMBER_PERMS = ["view_project", "view_milestones", "view_epics", "view_us", "view_tasks", "view_issues",
                "view_wiki_pages", "view_wiki_links", "add_us", "modify_us", "comment_us", "delete_us",
                "add_task", "modify_task", "comment_task", "delete_task", "add_issue", "modify_issue",
                "comment_issue", "add_epic", "modify_epic", "comment_epic", "add_wiki_page",
                "modify_wiki_page", "comment_wiki_page"]


@pytest.fixture
def project():
    from taiga_contrib_agenttokens.agents import ensure_agent_role
    p = f.ProjectFactory(slug="lab-x")
    role = ensure_agent_role(p)
    role.permissions = ["view_project", "view_us", "add_us", "modify_us", "comment_us", "view_tasks", "add_task",
                        "modify_task"]
    role.save()
    p._agent_role = role
    p._member_role = f.RoleFactory(project=p, name="Member", permissions=MEMBER_PERMS)
    return p


@pytest.fixture
def alice(idp, project):
    u = f.UserFactory(username="alice", email="alice@intern.test", full_name="Alice Intern")
    set_policy(u, "idp", idp)
    from taiga_contrib_authcore.models import ExternalIdentity
    ExternalIdentity.objects.create(idp=idp, sub="sub-a", user=u)
    f.MembershipFactory(project=project, user=u, role=project._member_role, token=None)
    return u


@pytest.fixture
def rel(alice, project):
    return create_twin(alice, "mcp")


@pytest.fixture
def twin(rel):
    return rel.twin


def jwt_for(user, idp=None, auth_time=None):
    method = "idp" if idp else "local_mfa"
    return issue_tokens(user, method=method, idp=idp, request=rf(), auth_time=auth_time)["auth_token"]


def H(tok):
    return {"HTTP_AUTHORIZATION": f"Bearer {tok}"}


def make_token(who, scopes=("read",), **kw):
    """who = a twin user (token of its owner acting only as the twin) or a human."""
    from taiga_contrib_agenttokens.agents import twin_rel
    r = twin_rel(who)
    defaults = dict(name="t", scopes=list(scopes), expires_at=timezone.now() + timedelta(days=1))
    if r is not None:
        defaults.update(user=r.owner, twin=r, allow_human=False, default_actor="agent")
    else:
        defaults.update(user=who)
    defaults.update(kw)
    return AccessToken.generate(**defaults)


def test_twin_is_service_user(twin, alice, project):
    assert twin.full_name == "Alice Intern (Agent: mcp)" and twin.username == "alice-agent-mcp"
    assert twin.auth_policy.mode == "service" and not twin.has_usable_password()
    m = project.memberships.get(user=twin)
    assert m.role == project._agent_role and not m.is_admin


def test_token_format_and_storage(twin):
    tok, plain = make_token(twin)
    assert plain.startswith(f"tgat_{tok.prefix}_") and len(plain.split("_", 2)[2]) >= 43
    assert plain.split("_", 2)[2] not in tok.secret_hash


# --- #12 read token ------------------------------------------------------------------
def test_12_read_token(client, twin, project):
    us = f.UserStoryFactory(project=project, owner=twin)
    _tok, plain = make_token(twin, ["read"])
    assert client.get(f"/api/v1/userstories?project={project.id}", **H(plain)).status_code == 200
    assert client.get(f"/api/v1/tasks?project={project.id}", **H(plain)).status_code == 200
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps({"subject": "x", "version": us.version}),
                          **H(plain))
    assert r.status_code == 403
    assert client.get("/api/v1/users", **H(plain)).status_code == 403
    assert client.get("/api/v1/users/me", **H(plain)).status_code == 200  # whoami for MCP servers
    assert client.get("/api/v1/memberships", **H(plain)).status_code == 403
    assert client.get(TOKENS, **H(plain)).status_code == 403


# --- #13 write token, history shows the twin --------------------------------------------
def test_13_write_token_creates_task_as_twin(client, twin, project):
    us = f.UserStoryFactory(project=project, owner=twin, milestone=None)  # no sprints at Metaways
    f.TaskStatusFactory(project=project)
    _tok, plain = make_token(twin, ["read", "write"])
    r = client.json.post("/api/v1/tasks", json.dumps({"project": project.id, "user_story": us.id,
                                                      "subject": "from agent"}), **H(plain))
    assert r.status_code == 201, r.content
    assert r.json()["owner"] == twin.id
    task = r.json()
    r = client.json.patch(f"/api/v1/tasks/{task['id']}", json.dumps({"subject": "changed by agent",
                                                                   "version": task["version"]}), **H(plain))
    assert r.status_code == 200, r.content
    hist = client.get(f"/api/v1/history/task/{task['id']}", **H(plain)).json()
    assert hist and hist[0]["user"]["name"] == "Alice Intern (Agent: mcp)"
    assert hist[0]["user"]["taiga_auth"]["actor"] == "agent"
    from taiga.projects.history.models import HistoryEntry
    names = {h.user["name"] for h in HistoryEntry.objects.filter(key=f"tasks.task:{task['id']}")}
    assert names == {"Alice Intern (Agent: mcp)"}
    # project settings stay read-only
    assert client.json.patch(f"/api/v1/projects/{project.id}", json.dumps({"name": "x"}), **H(plain)).status_code == 403


# --- #14 expired / revoked -----------------------------------------------------------
def test_14_expired_or_revoked(client, twin):
    tok, plain = make_token(twin)
    assert client.get("/api/v1/projects", **H(plain)).status_code == 200
    tok.expires_at = timezone.now() - timedelta(seconds=1)
    tok.save()
    assert client.get("/api/v1/projects", **H(plain)).status_code == 401
    tok2, plain2 = make_token(twin)
    tok2.revoked_at = timezone.now()
    tok2.save()
    assert client.get("/api/v1/projects", **H(plain2)).status_code == 401
    assert client.get("/api/v1/projects", **H(plain2[:-2] + "xx")).status_code == 401
    assert client.get("/api/v1/projects", **H("tgat_nope_nope")).status_code == 401


def test_token_of_deactivated_twin_invalid(client, twin):
    _tok, plain = make_token(twin)
    twin.is_active = False
    twin.save()
    assert client.get("/api/v1/projects", **H(plain)).status_code == 401


# --- #15 creation only with fresh proof ---------------------------------------------
def test_15_idp_requires_fresh_login(client, alice, rel, idp):
    old = jwt_for(alice, idp, auth_time=int(time.time()) - 3600)
    r = client.json.post(TOKENS, json.dumps({"name": "mcp", "act_as": "agent", "twin_id": rel.id}), **H(old))
    assert r.status_code == 403 and "reauth_required" in r.content.decode()
    fresh = jwt_for(alice, idp, auth_time=int(time.time()) - 30)
    r = client.json.post(TOKENS, json.dumps({"name": "mcp", "act_as": "agent", "twin_id": rel.id,
                                             "scopes": ["write"], "expires_in_days": 30}), **H(fresh))
    assert r.status_code == 201, r.content
    body = r.json()
    assert body["token"].startswith("tgat_") and body["scopes"] == ["read", "write"]
    listing = client.get(TOKENS, **H(fresh)).json()
    assert body["token"] not in json.dumps(listing) and listing["tokens"][0]["prefix"] == body["prefix"]
    assert AuthEvent.objects.filter(event="token_created").exists()


def test_15_local_mfa_requires_totp(client):
    u = f.UserFactory()
    set_policy(u, "local_mfa")
    secret = pyotp.random_base32()
    d = TotpDevice(user=u, confirmed_at=timezone.now())
    d.secret = secret
    d.save()
    j = jwt_for(u)
    assert client.json.post(TOKENS, json.dumps({"name": "x"}), **H(j)).status_code == 403
    assert client.json.post(TOKENS, json.dumps({"name": "x", "totp_code": "000000"}), **H(j)).status_code == 403
    r = client.json.post(TOKENS, json.dumps({"name": "x", "totp_code": pyotp.TOTP(secret).now()}), **H(j))
    assert r.status_code == 201


def test_local_without_mfa_plugin_cannot_create_tokens(client, monkeypatch):
    from django.apps import apps
    real = apps.is_installed
    monkeypatch.setattr(apps, "is_installed", lambda name: False if name == "taiga_contrib_mfa" else real(name))
    u = f.UserFactory()
    set_policy(u, "local_mfa")
    r = client.json.post(TOKENS, json.dumps({"name": "x", "totp_code": "123456"}), **H(jwt_for(u)))
    assert r.status_code == 403 and "mfa plugin" in r.content.decode()


def test_only_own_twins_and_limits(client, alice, rel, idp, project):
    bob = f.UserFactory()
    set_policy(bob, "local_mfa")
    f.MembershipFactory(project=project, user=bob, role=project._member_role, token=None)
    bobs = create_twin(bob, "bot")
    fresh = jwt_for(alice, idp)
    r = client.json.post(TOKENS, json.dumps({"name": "x", "act_as": "agent", "twin_id": bobs.id}), **H(fresh))
    assert r.status_code == 404
    # agent tokens: at most AGENT_TOKEN_MAX_DAYS (30), human tokens TOKEN_MAX_DAYS (90)
    r = client.json.post(TOKENS, json.dumps({"name": "x", "act_as": "agent", "twin_id": rel.id,
                                             "expires_in_days": 31}), **H(fresh))
    assert r.status_code == 400
    r = client.json.post(TOKENS, json.dumps({"name": "x", "expires_in_days": 90}), **H(fresh))
    assert r.status_code == 201
    r = client.json.post(TOKENS, json.dumps({"name": "x", "expires_in_days": 91}), **H(fresh))
    assert r.status_code == 400
    r = client.json.post(TOKENS, json.dumps({"name": "x", "scopes": ["admin"]}), **H(fresh))
    assert r.status_code == 400


def test_breakglass_cannot_create_tokens(client):
    u = f.UserFactory()
    set_policy(u, "breakglass")
    j = issue_tokens(u, method="local_mfa", request=rf("10.99.0.1"))["auth_token"]
    r = client.json.post(TOKENS, json.dumps({"name": "x"}), REMOTE_ADDR="10.99.0.1", **H(j))
    assert r.status_code == 403


def test_revoke_via_endpoint(client, alice, twin, idp):
    tok, plain = make_token(twin)
    j = jwt_for(alice, idp)
    assert client.json.post(f"{TOKENS}{tok.id}/revoke", "{}", **H(j)).status_code == 200
    assert client.get("/api/v1/projects", **H(plain)).status_code == 401
    stranger = f.UserFactory()
    set_policy(stranger, "local_mfa")
    tok2, _ = make_token(twin)  # belongs to alice
    assert client.json.post(f"{TOKENS}{tok2.id}/revoke", "{}", **H(jwt_for(stranger))).status_code == 404


# --- #16 twin cannot log in interactively ---------------------------------------
def test_16_twin_no_interactive_login(client, twin):
    for body in ({"type": "normal", "username": twin.username, "password": "x"},
                 {"type": "local_mfa", "username": twin.username, "password": "x"},
                 {"type": "oidc", "code": "x"}):
        r = client.json.post("/api/v1/auth", json.dumps(body))
        assert r.status_code in (400, 403) and "auth_token" not in r.content.decode()
    with pytest.raises(PolicyDenied):
        assert_can_issue(twin, "local_mfa", rf())


# --- misc ----------------------------------------------------------------------------
def test_allowed_project_ids_best_effort(client, twin, project):
    _tok, plain = make_token(twin, allowed_project_ids=[project.id + 1000])
    assert client.get(f"/api/v1/userstories?project={project.id}", **H(plain)).status_code == 403
    _tok, plain = make_token(twin, allowed_project_ids=[project.id])
    assert client.get(f"/api/v1/userstories?project={project.id}", **H(plain)).status_code == 200


def test_allowed_paths_only_narrow(client, twin, project):
    _tok, plain = make_token(twin, allowed_paths=["/api/v1/tasks", "/api/v1/users"])
    assert client.get(f"/api/v1/tasks?project={project.id}", **H(plain)).status_code == 200
    assert client.get(f"/api/v1/userstories?project={project.id}", **H(plain)).status_code == 403
    assert client.get("/api/v1/users", **H(plain)).status_code == 403  # stays blocked


def test_other_bearer_still_goes_to_jwt(client, alice, idp):
    assert client.get("/api/v1/users/me", **H(jwt_for(alice, idp))).status_code == 200
    assert client.get("/api/v1/users/me", **H("garbage")).status_code == 401


def test_last_used_throttled(client, twin):
    tok, plain = make_token(twin)
    client.get("/api/v1/projects", **H(plain))
    tok.refresh_from_db()
    first = tok.last_used_at
    client.get("/api/v1/projects", **H(plain))
    tok.refresh_from_db()
    assert first is not None and tok.last_used_at == first
    assert AuthEvent.objects.filter(event="token_used").count() == 1
