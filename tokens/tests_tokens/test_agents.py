"""Agent twins: automatic memberships, role subset rule, exclusions, actor header, networks,
history marker, project admin page, exchanged IdP tokens (mode B)."""
import json
import time
from unittest import mock

import pytest
from joserfc import jwt as jose_jwt
from joserfc.jwk import KeySet, RSAKey

from tests import factories as f
from taiga_contrib_authcore.models import AuthEvent, ExternalIdentity, IdentityProvider
from taiga_contrib_authcore.policy import set_policy
from taiga_contrib_agenttokens import agents
from taiga_contrib_agenttokens.models import AccessToken, AgentTwin, ProjectAgentSettings, TwinProjectState

from .test_tokens import MEMBER_PERMS, TOKENS, H, jwt_for, make_token

pytestmark = pytest.mark.django_db
VIEWER_PERMS = ["view_project", "view_us", "view_tasks", "view_milestones", "view_epics", "view_issues",
                "view_wiki_pages", "view_wiki_links"]


@pytest.fixture
def idp():
    i = IdentityProvider(slug="tine-a", label="Tine A", issuer="https://idp.example", client_id="taiga",
                         email_domains=["intern.test"])
    i.client_secret = "x"
    i.save()
    return i


@pytest.fixture
def project():
    p = f.ProjectFactory(slug="agents-x")
    p._member_role = f.RoleFactory(project=p, name="Member", permissions=MEMBER_PERMS)
    p._viewer_role = f.RoleFactory(project=p, name="Viewer", permissions=VIEWER_PERMS)
    return p


@pytest.fixture
def alice(idp, project):
    u = f.UserFactory(username="alice", email="alice@intern.test", full_name="Alice Intern")
    set_policy(u, "idp", idp)
    ExternalIdentity.objects.create(idp=idp, sub="sub-alice", user=u)
    f.MembershipFactory(project=project, user=u, role=project._member_role, token=None)
    return u


@pytest.fixture
def admin_user(project):
    u = f.UserFactory(username="padmin")
    set_policy(u, "local_mfa")
    f.MembershipFactory(project=project, user=u, role=project._member_role, is_admin=True, token=None)
    return u


def member(project, user):
    return project.memberships.filter(user=user).first()


def state(project, rel):
    s = TwinProjectState.objects.filter(project=project, twin=rel).first()
    return s.state if s else None


# --- creation and memberships ----------------------------------------------------------------

def test_project_gets_agent_role_and_twin_joins(alice, project, client, idp):
    r = client.json.post(TOKENS + "twins/", json.dumps({"name": "ci"}), **H(jwt_for(alice, idp)))
    assert r.status_code == 201, r.content
    body = r.json()
    assert body["username"] == "alice-agent-ci" and body["full_name"] == "Alice Intern (Agent: ci)"
    rel = AgentTwin.objects.get(pk=body["id"])
    role = ProjectAgentSettings.objects.get(project=project).default_role
    assert role.name == "Agent" and not role.computable and "delete_us" not in role.permissions
    m = member(project, rel.twin)
    assert m.role == role and not m.is_admin
    assert body["projects"] == [{"id": project.id, "name": project.name, "slug": project.slug, "state": "member",
                                 "role": "Agent"}]
    assert rel.twin.photo  # avatar with robot badge
    from taiga.projects.notifications.choices import NotifyLevel
    from taiga.projects.notifications.models import NotifyPolicy
    assert NotifyPolicy.objects.get(user=rel.twin, project=project).notify_level == NotifyLevel.none
    assert rel.twin.email == "alice+agent-ci@intern.test"


def test_new_project_membership_adds_twin_and_leaving_removes_it(alice, project):
    rel = agents.create_twin(alice, "ci")
    p2 = f.ProjectFactory()
    m = f.MembershipFactory(project=p2, user=alice, role=f.RoleFactory(project=p2, permissions=MEMBER_PERMS),
                            token=None)
    assert member(p2, rel.twin) is not None
    m.delete()
    assert member(p2, rel.twin) is None


def test_names_and_limits(alice, settings):
    agents.create_twin(alice, "ci")
    with pytest.raises(ValueError):
        agents.create_twin(alice, "ci")
    with pytest.raises(ValueError):
        agents.create_twin(alice, "Not Valid")
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "AGENT_MAX_TWINS": 2}
    agents.create_twin(alice, "two")
    with pytest.raises(ValueError):
        agents.create_twin(alice, "three")


def test_twin_follows_owner_name_and_activity(alice, project):
    rel = agents.create_twin(alice, "ci")
    alice.full_name = "Alice Renamed"
    alice.save()
    rel.twin.refresh_from_db()
    assert rel.twin.full_name == "Alice Renamed (Agent: ci)"
    alice.is_active = False
    alice.save()
    rel.twin.refresh_from_db()
    assert not rel.twin.is_active
    alice.is_active = True
    alice.save()
    rel.twin.refresh_from_db()
    assert rel.twin.is_active


# --- subset rule ---------------------------------------------------------------------------------

def test_twin_suspended_while_owner_has_fewer_rights(alice, project):
    m = member(project, alice)
    m.role = project._viewer_role
    m.save()
    rel = agents.create_twin(alice, "ci")
    assert member(project, rel.twin) is None and state(project, rel) == "suspended"
    m.role = project._member_role
    m.save()
    assert member(project, rel.twin) is not None and state(project, rel) is None
    # owner's role loses rights later -> twin suspended again
    m.role = project._viewer_role
    m.save()
    assert member(project, rel.twin) is None and state(project, rel) == "suspended"
    assert AuthEvent.objects.filter(event="twin_suspended").exists()


def test_role_permission_change_is_rechecked(alice, project):
    rel = agents.create_twin(alice, "ci")
    agent_role = member(project, rel.twin).role
    agent_role.permissions = agent_role.permissions + ["delete_project"]  # not even an admin permission of alice
    agent_role.save()
    assert member(project, rel.twin) is None and state(project, rel) == "suspended"
    agent_role.permissions = [p for p in agent_role.permissions if p != "delete_project"]
    agent_role.save()
    assert member(project, rel.twin) is not None


def test_manual_role_by_admin_kept_but_subset_rule_applies(alice, project):
    rel = agents.create_twin(alice, "ci")
    tm = member(project, rel.twin)
    tm.role = project._viewer_role  # weaker: fine
    tm.save()
    assert member(project, rel.twin).role == project._viewer_role
    strong = f.RoleFactory(project=project, name="Strong", permissions=MEMBER_PERMS + ["delete_milestone"])
    tm = member(project, rel.twin)
    tm.role = strong
    tm.save()
    assert member(project, rel.twin) is None
    st = TwinProjectState.objects.get(project=project, twin=rel)
    assert st.state == "suspended" and st.role == strong  # restored with this role once it fits
    strong.permissions = MEMBER_PERMS
    strong.save()
    assert member(project, rel.twin).role == strong


def test_twin_never_admin(alice, project):
    rel = agents.create_twin(alice, "ci")
    tm = member(project, rel.twin)
    tm.is_admin = True
    tm.save()
    assert not member(project, rel.twin).is_admin


# --- exclusion by project admins -------------------------------------------------------------------

def test_admin_removal_is_remembered_and_restorable(alice, project, admin_user, client):
    rel = agents.create_twin(alice, "ci")
    member(project, rel.twin).delete()
    assert state(project, rel) == "excluded"
    m = member(project, alice)  # changes of the owner's membership do not bring it back
    m.save()
    agents.sync_twin(rel)
    assert member(project, rel.twin) is None
    url = f"{TOKENS}projects/{project.id}/agents"
    j = jwt_for(admin_user)
    body = client.get(url, **H(j)).json()
    assert [t["state"] for t in body["twins"]] == ["excluded"]
    r = client.json.post(f"{url}/{rel.id}/restore", "{}", **H(j))
    assert r.status_code == 200 and member(project, rel.twin) is not None


def test_project_page_only_for_admins_and_default_role(alice, project, admin_user, client, idp):
    url = f"{TOKENS}projects/{project.id}/agents"
    assert client.get(url, **H(jwt_for(alice, idp))).status_code == 403
    j = jwt_for(admin_user)
    r = client.json.put(url, json.dumps({"default_role_id": project._viewer_role.id}), **H(j))
    assert r.status_code == 200 and r.json()["default_role_id"] == project._viewer_role.id
    rel = agents.create_twin(alice, "ci")
    assert member(project, rel.twin).role == project._viewer_role
    other = f.ProjectFactory()
    r = client.json.put(url, json.dumps({"default_role_id": other.roles.first().id}), **H(j))
    assert r.status_code == 400


def test_deleting_default_role_moves_default_to_target(alice, project, admin_user, client):
    rel = agents.create_twin(alice, "ci")
    default = ProjectAgentSettings.objects.get(project=project).default_role
    r = client.delete(f"/api/v1/roles/{default.id}?moveTo={project._viewer_role.id}", **H(jwt_for(admin_user)))
    assert r.status_code == 204, r.content
    assert ProjectAgentSettings.objects.get(project=project).default_role == project._viewer_role
    assert member(project, rel.twin).role == project._viewer_role


# --- deactivation ----------------------------------------------------------------------------------

def test_owner_removes_agent(alice, project, client, idp):
    rel = agents.create_twin(alice, "ci")
    tok, plain = make_token(rel.twin)
    r = client.json.post(f"{TOKENS}twins/{rel.id}/deactivate", "{}", **H(jwt_for(alice, idp)))
    assert r.status_code == 200
    rel.refresh_from_db()
    rel.twin.refresh_from_db()
    tok.refresh_from_db()
    assert not rel.active and not rel.twin.is_active and tok.revoked_at is not None
    assert member(project, rel.twin) is None
    assert client.get("/api/v1/projects", **H(plain)).status_code == 401
    again = agents.create_twin(alice, "ci")  # same name: reactivated, same account
    assert again.pk == rel.pk and member(project, again.twin) is not None


def test_agents_switched_off(alice, project, client, settings, idp):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(alice, allow_human=True, twin=rel)
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "AGENTS": False}
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="agent", **H(plain)).status_code == 401
    assert client.get("/api/v1/projects", **H(plain)).status_code == 401  # default is the agent, never the human
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="human", **H(plain)).status_code == 200
    r = client.json.post(TOKENS + "twins/", json.dumps({"name": "x"}), **H(jwt_for(alice, idp)))
    assert r.status_code == 400
    agents.sync_all()
    rel.twin.refresh_from_db()
    assert not rel.twin.is_active and member(project, rel.twin) is not None  # kept for re-enabling


# --- actor header and networks ----------------------------------------------------------------------

def _task_setup(project, owner):
    us = f.UserStoryFactory(project=project, owner=owner, milestone=None)
    f.TaskStatusFactory(project=project)
    return us


def test_actor_header_selects_identity(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    us = _task_setup(project, alice)
    # stored default "human" (token from before migration 0005) is ignored: without header -> agent
    _tok, plain = make_token(alice, ["read", "write"], allow_human=True, twin=rel, default_actor="human")
    body = json.dumps({"project": project.id, "user_story": us.id, "subject": "t"})
    r = client.json.post("/api/v1/tasks", body, **H(plain))
    assert r.status_code == 201 and r.json()["owner"] == rel.twin.id
    r = client.json.post("/api/v1/tasks", body, HTTP_X_TAIGA_ACTOR="human", **H(plain))
    assert r.status_code == 201 and r.json()["owner"] == alice.id
    r = client.json.post("/api/v1/tasks", body, HTTP_X_TAIGA_ACTOR="agent", HTTP_X_AGENT_SESSION="s-1",
                         HTTP_X_AGENT_MODEL="m-1", **H(plain))
    assert r.status_code == 201 and r.json()["owner"] == rel.twin.id
    from taiga.projects.history.models import HistoryEntry
    entry = HistoryEntry.objects.filter(key=f"tasks.task:{r.json()['id']}").first()
    assert entry.user["taiga_auth"] == {"actor": "agent", "owner": "alice", "twin": "ci", "via": None,
                                        "session": "s-1", "model": "m-1"}
    ev = AuthEvent.objects.filter(event="agent_request").latest("id")
    assert ev.data["session"] == "s-1" and ev.data["owner"] == "alice"
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="robot", **H(plain)).status_code == 403
    human_only, plain2 = make_token(alice)
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="agent", **H(plain2)).status_code == 403


def test_agent_only_token_refuses_human_header(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(rel.twin, ["read", "write"])
    r = client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="human", **H(plain))
    assert r.status_code == 403 and "may not act as human" in r.json()["_error_message"]
    assert client.get("/api/v1/projects", **H(plain)).status_code == 200


def test_twin_can_be_assigned_to_user_story(alice, project, client):
    """Taiga validates assigned_to against memberships, assigned_users not at all."""
    rel = agents.create_twin(alice, "ci")
    project.roles.update(computable=False)  # no story points needed
    us = f.UserStoryFactory(project=project, owner=alice, milestone=None,
                            status=f.UserStoryStatusFactory(project=project))
    _tok, plain = make_token(alice, ["read", "write"])
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps(
        {"assigned_users": [rel.twin.id], "assigned_to": rel.twin.id, "version": us.version}), **H(plain))
    assert r.status_code == 200, r.content
    assert r.json()["assigned_users"] == [rel.twin.id] and r.json()["assigned_to"] == rel.twin.id
    stranger = f.UserFactory()
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps(
        {"assigned_users": [stranger.id], "version": r.json()["version"]}), **H(plain))
    assert r.status_code == 200 and stranger.id in r.json()["assigned_users"]  # no membership check


def tm_perms(project):
    return list(ProjectAgentSettings.objects.get(project=project).default_role.permissions)


def test_admin_permissions_suspend_twin_even_if_owner_is_admin(alice, project, admin_user, client, idp):
    """Decided 21.12.2026: twins never get administrative permissions. A role built via the API
    with e.g. modify_project suspends the twin, also if its person is project admin."""
    from taiga.permissions.choices import ADMINS_PERMISSIONS
    from taiga.permissions.services import user_has_perm
    assert agents.admin_permissions() == {"modify_project", "delete_project", "add_member", "remove_member",
                                          "admin_project_values", "admin_roles"} == {p for p, _ in ADMINS_PERMISSIONS}
    rel = agents.create_twin(alice, "ci")
    am = member(project, alice)
    am.is_admin = True
    am.save()
    strong = f.RoleFactory(project=project, name="Strong", permissions=tm_perms(project) + ["modify_project"])
    tm = member(project, rel.twin)
    tm.role = strong
    tm.save()
    assert member(project, rel.twin) is None
    st = TwinProjectState.objects.get(project=project, twin=rel)
    assert st.state == "suspended" and st.role == strong
    assert not user_has_perm(rel.twin, "modify_project", project)
    strong.permissions = tm_perms(project)  # admin permission removed -> back with this role
    strong.save()
    assert member(project, rel.twin).role == strong
    # the default agent role: admin permissions suspend all twins; the agents page refuses such a role
    default = ProjectAgentSettings.objects.get(project=project).default_role
    member(project, rel.twin).delete()  # excluded by admin ...
    TwinProjectState.objects.filter(twin=rel).delete()  # ... and restored with the default role
    agents.sync_twin(rel)
    assert member(project, rel.twin).role == default
    default.permissions = list(default.permissions) + ["admin_roles"]
    default.save()
    assert member(project, rel.twin) is None
    r = client.json.put(f"{TOKENS}projects/{project.id}/agents", json.dumps({"default_role_id": strong.id}),
                        **H(jwt_for(admin_user)))
    assert r.status_code == 200, r.content
    strong.permissions = list(strong.permissions) + ["add_member"]
    strong.save()
    other = f.RoleFactory(project=project, name="Admins", permissions=["view_project", "remove_member"])
    r = client.json.put(f"{TOKENS}projects/{project.id}/agents", json.dumps({"default_role_id": other.id}),
                        **H(jwt_for(admin_user)))
    assert r.status_code == 400


def test_agent_requests_only_from_agent_networks(alice, project, client, settings):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(alice, allow_human=True, twin=rel)
    outside = {"REMOTE_ADDR": "203.0.113.5"}
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="agent", **outside, **H(plain)).status_code == 403
    assert client.get("/api/v1/projects", **outside, **H(plain)).status_code == 403  # no header: agent
    human = {"HTTP_X_TAIGA_ACTOR": "human", **outside}
    assert client.get("/api/v1/projects", **human, **H(plain)).status_code == 200
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "TOKEN_NETWORKS": ["10.0.0.0/8"]}
    assert client.get("/api/v1/projects", **human, **H(plain)).status_code == 403
    assert AuthEvent.objects.filter(event="token_denied", data__reason="token_network").exists()


def test_twin_cannot_use_token_endpoints(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(rel.twin)
    assert client.get(TOKENS, HTTP_X_TAIGA_ACTOR="agent", **H(plain)).status_code == 403  # path blocked


def test_mail_settings(alice, project, client, idp):
    rel = agents.create_twin(alice, "ci")
    j = jwt_for(alice, idp)
    url = f"{TOKENS}twins/{rel.id}"
    r = client.json.patch(url, json.dumps({"mail_mode": "custom", "email": "bot@elsewhere.example"}), **H(j))
    assert r.status_code == 200 and r.json()["email"] == "bot@elsewhere.example"
    from taiga.projects.notifications.choices import NotifyLevel
    from taiga.projects.notifications.models import NotifyPolicy
    assert NotifyPolicy.objects.get(user=rel.twin, project=project).notify_level == NotifyLevel.involved
    r = client.json.patch(url, json.dumps({"mail_mode": "custom", "email": alice.email}), **H(j))
    assert r.status_code == 400  # address of another account
    r = client.json.patch(url, json.dumps({"mail_mode": "off"}), **H(j))
    assert r.json()["email"] == "alice+agent-ci@intern.test"


def test_token_with_new_agent(alice, project, client, idp):
    r = client.json.post(TOKENS, json.dumps({"name": "mcp", "act_as": "both", "new_twin_name": "assistant",
                                             "default_actor": "human", "expires_in_days": 7}),  # ignored
                         **H(jwt_for(alice, idp)))
    assert r.status_code == 201, r.content
    b = r.json()
    assert b["actors"] == ["human", "agent"] and b["twin"]["name"] == "assistant" and b["default_actor"] == "agent"
    assert member(project, AgentTwin.objects.get(name="assistant").twin) is not None
    listing = client.get(TOKENS, **H(jwt_for(alice, idp))).json()
    assert listing["agents"] and [t["name"] for t in listing["twins"]] == ["assistant"]


@pytest.mark.django_db(transaction=True)
def test_migration_moved_twin_tokens_to_owner():
    """0002: tokens that belonged to a twin belong to its owner and act only as the twin."""
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor
    owner = f.UserFactory(username="o1")  # before going back (signals use the current schema)
    tw = f.UserFactory(username="o1-agent")
    executor = MigrationExecutor(connection)
    app = "taiga_contrib_agenttokens"
    executor.migrate([(app, "0001_initial")])
    old = executor.loader.project_state([(app, "0001_initial")]).apps
    old.get_model(app, "AgentTwin").objects.create(owner_id=owner.id, twin_id=tw.id, agent_type="")
    old.get_model(app, "AccessToken").objects.create(user_id=tw.id, name="t", prefix="abcdefgh", secret_hash="x",
                                                     scopes=["read"], expires_at="2030-01-01T00:00:00Z")
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(executor.loader.graph.leaf_nodes())
    tok = AccessToken.objects.get(prefix="abcdefgh")
    assert tok.user_id == owner.id and tok.twin.name == "agent" and not tok.allow_human
    assert tok.default_actor == "agent"


@pytest.mark.django_db(transaction=True)
def test_migration_both_tokens_default_to_agent():
    """0005: tokens with a twin and stored default "human" act as the agent without header."""
    from django.db import connection
    from django.db.migrations.executor import MigrationExecutor
    owner = f.UserFactory(username="o2")
    tw = f.UserFactory(username="o2-agent-x")
    executor = MigrationExecutor(connection)
    app = "taiga_contrib_agenttokens"
    executor.migrate([(app, "0004_project_agent_settings")])
    old = executor.loader.project_state([(app, "0004_project_agent_settings")]).apps
    rel = old.get_model(app, "AgentTwin").objects.create(owner_id=owner.id, twin_id=tw.id, name="x")
    Tok = old.get_model(app, "AccessToken")
    for prefix, twin in (("both0001", rel), ("human001", None)):
        Tok.objects.create(user_id=owner.id, twin=twin, allow_human=True, default_actor="human", name="t",
                           prefix=prefix, secret_hash="x", scopes=["read"], expires_at="2030-01-01T00:00:00Z")
    executor = MigrationExecutor(connection)
    executor.loader.build_graph()
    executor.migrate(executor.loader.graph.leaf_nodes())
    assert AccessToken.objects.get(prefix="both0001").default_actor == "agent"
    assert AccessToken.objects.get(prefix="human001").default_actor == "human"


# --- mode B: exchanged IdP tokens with act ----------------------------------------------------------

class FakeIdP:
    def __init__(self):
        self.key = RSAKey.generate_key(2048, parameters={"kid": "k1", "alg": "RS256", "use": "sig"})

    def get_json(self, url):
        if url.endswith("/.well-known/openid-configuration"):
            return {"issuer": "https://idp.example", "jwks_uri": "https://idp.example/jwks"}
        return KeySet([self.key]).as_dict(private=False)

    def token(self, **claims):
        now = int(time.time())
        base = {"iss": "https://idp.example", "aud": "https://taiga.test", "sub": "sub-alice", "iat": now,
                "exp": now + 300, "scope": "taiga:read taiga:write"}
        base.update(claims)
        return jose_jwt.encode({"alg": "RS256", "kid": "k1"}, {k: v for k, v in base.items() if v is not None},
                               self.key)


@pytest.fixture
def exchange(settings, idp):
    from django.core.cache import cache
    from taiga_contrib_oidcmulti import provider
    cache.clear()
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "EXCHANGE_IDPS": ["tine-a"],
                           "EXCHANGE_AUDIENCE": "https://taiga.test"}
    fake = FakeIdP()
    with mock.patch.object(provider, "_get_json", side_effect=fake.get_json):
        yield fake


def test_exchanged_token_with_act_acts_as_twin(alice, project, client, exchange):
    us = _task_setup(project, alice)
    t = exchange.token(act={"sub": "claude-code"})
    body = json.dumps({"project": project.id, "user_story": us.id, "subject": "via gateway"})
    r = client.json.post("/api/v1/tasks", body, **H(t))
    assert r.status_code == 201, r.content
    rel = AgentTwin.objects.get(owner=alice, act_id="claude-code")  # created automatically
    assert r.json()["owner"] == rel.twin.id and rel.name == "claude-code"
    # human via agent: the human acts, the record shows the agent
    r = client.json.post("/api/v1/tasks", body, HTTP_X_TAIGA_ACTOR="human", **H(t))
    assert r.status_code == 201 and r.json()["owner"] == alice.id
    from taiga.projects.history.models import HistoryEntry
    entry = HistoryEntry.objects.filter(key=f"tasks.task:{r.json()['id']}").first()
    assert entry.user["pk"] == alice.id and entry.user["taiga_auth"]["via"] == "agent:claude-code"


def test_exchanged_token_rules(alice, project, client, exchange, settings):
    assert client.get("/api/v1/projects", **H(exchange.token(act={"sub": "a"})),
                      REMOTE_ADDR="203.0.113.5").status_code == 403  # agent outside the gateway network
    assert client.get("/api/v1/projects", **H(exchange.token(aud="other"))).status_code == 401
    assert client.get("/api/v1/projects", **H(exchange.token(sub="unknown"))).status_code == 401
    assert client.get("/api/v1/projects", **H(exchange.token(scope="openid"))).status_code == 403
    ro = exchange.token(scope="taiga:read", act={"sub": "a"})
    assert client.get("/api/v1/projects", **H(ro)).status_code == 200
    assert client.json.post("/api/v1/tasks", "{}", **H(ro)).status_code == 403
    no_act = exchange.token()
    assert client.get("/api/v1/users", **H(no_act)).status_code == 403  # token path rules apply
    assert client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="agent", **H(no_act)).status_code == 403
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "EXCHANGE_AUTO_CREATE_TWINS": False}
    assert client.get("/api/v1/projects", **H(exchange.token(act={"sub": "unknown-agent"}))).status_code == 403
    # Taiga's own JWTs still work
    assert client.get("/api/v1/projects", **H(jwt_for(alice, IdentityProvider.objects.get()))).status_code == 200


def test_deleting_project_or_users_with_agents(alice, project, admin_user):
    rel = agents.create_twin(alice, "ci")
    p2 = f.ProjectFactory()
    f.MembershipFactory(project=p2, user=alice, role=f.RoleFactory(project=p2, permissions=MEMBER_PERMS), token=None)
    assert member(p2, rel.twin) is not None
    p2.delete_related_content()  # like Taiga's project deletion (disconnects Taiga's own signals)
    p2.delete()
    assert not TwinProjectState.objects.filter(twin=rel).exists()
    rel.twin.delete()  # deleting the agent account (e.g. by a Taiga admin)
    assert not AgentTwin.objects.filter(pk=rel.pk).exists()
    rel2 = agents.create_twin(alice, "ci")
    alice.delete()
    assert not AgentTwin.objects.filter(pk=rel2.pk).exists()
    rel2.twin.refresh_from_db()
    assert not rel2.twin.is_active  # agent account without its person: deactivated



# --- read paths for MCP servers (handover 21.12.2026) ------------------------------------------

def test_rules_users_me_and_epics():
    from taiga_contrib_agenttokens.rules import is_allowed
    for m in ("GET", "HEAD", "OPTIONS"):
        assert is_allowed("/api/v1/users/me", m) and is_allowed("/api/v1/users/me/", m)
    for m in ("PATCH", "PUT", "POST", "DELETE"):
        assert not is_allowed("/api/v1/users/me", m)
    for p in ("/api/v1/users", "/api/v1/users/1", "/api/v1/users/me/x", "/api/v1/users/me-x"):
        assert not is_allowed(p, "GET")
    for p in ("/api/v1/epics", "/api/v1/epics/1", "/api/v1/epics/1/related_userstories"):
        assert is_allowed(p, "GET")
        for m in ("POST", "PATCH", "PUT", "DELETE"):
            assert not is_allowed(p, m)
    assert not is_allowed("/api/v1/epics/1/related_userstories/bulk_create", "POST")
    # allowed_paths narrows both; /users/me only if named exactly
    assert not is_allowed("/api/v1/users/me", "GET", ["/api/v1/userstories"])
    assert not is_allowed("/api/v1/users/me", "GET", ["/api/v1"])
    assert is_allowed("/api/v1/users/me", "GET", ["/api/v1/users/me", "/api/v1/userstories"])
    assert not is_allowed("/api/v1/epics", "GET", ["/api/v1/userstories"])
    assert is_allowed("/api/v1/epics/3", "GET", ["/api/v1/epics"])


def test_users_me_shows_who_acts(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(alice, ["read"], allow_human=True, twin=rel)
    r = client.get("/api/v1/users/me", **H(plain))
    assert r.status_code == 200 and r.json()["id"] == rel.twin.id and r.json()["username"] == "alice-agent-ci"
    r = client.get("/api/v1/users/me", HTTP_X_TAIGA_ACTOR="human", **H(plain))
    assert r.status_code == 200 and r.json()["id"] == alice.id
    assert client.patch("/api/v1/users/me", "{}", content_type="application/json", **H(plain)).status_code == 403
    assert client.get(f"/api/v1/users/{alice.id}", **H(plain)).status_code == 403


def test_actor_error_type_is_stable(alice, project, client):
    _tok, plain = make_token(alice)  # human only
    r = client.get("/api/v1/projects", HTTP_X_TAIGA_ACTOR="agent", HTTP_ACCEPT_LANGUAGE="de", **H(plain))
    assert r.status_code == 403
    assert r.json()["_error_type"] == "taiga_contrib_agenttokens.actor.ActorNotAllowed"


def _epic_setup(project, owner):
    project.roles.update(computable=False)
    project.is_epics_activated = True
    project.save()
    st = f.UserStoryStatusFactory(project=project)
    us = f.UserStoryFactory(project=project, owner=owner, milestone=None, status=st)
    epic = f.EpicFactory(project=project, owner=owner, status=f.EpicStatusFactory(project=project),
                         tags=["public-ai"])
    return us, epic


def test_epics_read_only_for_agents(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    us, epic = _epic_setup(project, alice)
    f.RelatedUserStory(epic=epic, user_story=us)
    _tok, plain = make_token(rel.twin, ["read", "write"])
    r = client.get(f"/api/v1/epics?project={project.id}", **H(plain))
    assert r.status_code == 200 and r.json()[0]["tags"][0][0] == "public-ai"
    assert client.get(f"/api/v1/epics/{epic.id}", **H(plain)).status_code == 200
    assert client.get(f"/api/v1/epics/{epic.id}/related_userstories", **H(plain)).status_code == 200
    body = json.dumps({"tags": ["private-ai"], "version": epic.version})
    assert client.json.patch(f"/api/v1/epics/{epic.id}", body, **H(plain)).status_code == 403
    body = json.dumps({"epic": epic.id, "user_story": us.id})
    assert client.json.post(f"/api/v1/epics/{epic.id}/related_userstories", body, **H(plain)).status_code == 403
    assert client.delete(f"/api/v1/epics/{epic.id}/related_userstories/{us.id}", **H(plain)).status_code == 403


def test_agent_cannot_change_epics_project_or_project_tags_via_stories(alice, project, client):
    """Report for the MCP: story paths allow all methods; check what they can change."""
    from taiga.projects.epics.models import RelatedUserStory
    rel = agents.create_twin(alice, "ci")
    us, epic = _epic_setup(project, alice)
    other_epic = f.EpicFactory(project=project, owner=alice, status=epic.status)
    f.RelatedUserStory(epic=epic, user_story=us)
    project.tags = ["contracted-ai"]
    project.save()
    _tok, plain = make_token(rel.twin, ["read", "write"])
    # epics in a story PATCH are ignored by Taiga
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps(
        {"epics": [{"id": other_epic.id}], "epic_order": 1, "tags": ["private-ai"], "version": us.version}), **H(plain))
    assert r.status_code == 200, r.content
    assert list(RelatedUserStory.objects.filter(user_story=us).values_list("epic_id", flat=True)) == [epic.id]
    # story tags never change the project's own tags (only the tag colour list)
    project.refresh_from_db()
    assert project.tags == ["contracted-ai"]
    # creating a story cannot attach it to an epic
    r = client.json.post("/api/v1/userstories", json.dumps(
        {"project": project.id, "subject": "new", "epic_id": other_epic.id, "epics": [other_epic.id]}), **H(plain))
    assert r.status_code == 201, r.content
    assert not RelatedUserStory.objects.filter(user_story_id=r.json()["id"]).exists()
    r = client.json.post("/api/v1/userstories/bulk_create", json.dumps(
        {"project_id": project.id, "bulk_stories": "a\nb", "epic_id": other_epic.id}), **H(plain))
    assert r.status_code == 200, r.content
    assert not RelatedUserStory.objects.filter(epic=other_epic).exists()


def test_agent_cannot_move_items_to_another_project(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    us, _epic = _epic_setup(project, alice)
    task = f.TaskFactory(project=project, user_story=us, owner=alice, milestone=None,
                         status=f.TaskStatusFactory(project=project))
    target = f.ProjectFactory(slug="agents-y")
    f.MembershipFactory(project=target, user=alice, role=f.RoleFactory(project=target, permissions=MEMBER_PERMS),
                        token=None)
    _tok, plain = make_token(alice, ["read", "write"], allow_human=True, twin=rel)
    body = json.dumps({"project": target.id, "version": us.version})
    r = client.json.patch(f"/api/v1/userstories/{us.id}", body, **H(plain))
    assert r.status_code == 403 and r.json()["_error_type"] == "taiga_contrib_agenttokens.actor.AgentMoveDenied"
    r = client.json.patch(f"/api/v1/tasks/{task.id}", json.dumps({"project": target.id, "version": task.version}),
                          **H(plain))
    assert r.status_code == 403
    r = client.patch(f"/api/v1/userstories/{us.id}", f"project={target.id}",
                     content_type="application/x-www-form-urlencoded", **H(plain))
    assert r.status_code == 403  # agents must send JSON here
    # same project and other fields still work
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps(
        {"project": project.id, "subject": "renamed", "version": us.version}), **H(plain))
    assert r.status_code == 200, r.content
    # the person (X-Taiga-Actor: human) is not restricted by taiga-auth (Taiga's own rules apply)
    r = client.json.patch(f"/api/v1/userstories/{us.id}", json.dumps(
        {"project": target.id, "version": r.json()["version"]}), HTTP_X_TAIGA_ACTOR="human", **H(plain))
    assert r.status_code != 403 or "AgentMoveDenied" not in r.content.decode()


# --- agent marker and token actors for MCP servers ------------------------------------------------

def test_users_me_marks_agents_and_token_actors(alice, project, client, idp):
    rel = agents.create_twin(alice, "ci")
    _tok, agent_only = make_token(rel.twin, ["read", "write"])
    d = client.get("/api/v1/users/me", **H(agent_only)).json()
    assert d["id"] == rel.twin.id and d["is_agent"] is True
    assert d["agent_owner"] == {"id": alice.id, "username": "alice", "full_name": "Alice Intern"}
    assert d["access_token"] == {"type": "access_token", "actor": "agent", "actors": ["agent"],
                                 "scopes": ["read", "write"]}
    _tok, both = make_token(alice, ["read"], allow_human=True, twin=rel)
    d = client.get("/api/v1/users/me", **H(both)).json()
    assert d["is_agent"] is True and d["access_token"]["actors"] == ["human", "agent"]
    d = client.get("/api/v1/users/me", HTTP_X_TAIGA_ACTOR="human", **H(both)).json()
    assert d["id"] == alice.id and d["is_agent"] is False and d["agent_owner"] is None
    assert d["access_token"] == {"type": "access_token", "actor": "human", "actors": ["human", "agent"],
                                 "scopes": ["read"]}
    d = client.get("/api/v1/users/me", **H(jwt_for(alice, idp))).json()  # web UI: no access_token
    assert d["is_agent"] is False and "access_token" not in d


def test_exchanged_token_actors_in_users_me(alice, project, client, exchange):
    d = client.get("/api/v1/users/me", **H(exchange.token(act={"sub": "gw"}))).json()
    assert d["is_agent"] is True
    assert d["access_token"] == {"type": "exchanged", "actor": "agent", "actors": ["agent", "human"],
                                 "scopes": ["read", "write"]}


def test_project_members_mark_agents(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    _tok, plain = make_token(rel.twin)
    for url in (f"/api/v1/projects/{project.id}", f"/api/v1/projects/by_slug?slug={project.slug}"):
        r = client.get(url, **H(plain))
        assert r.status_code == 200, r.content
        members = {m["id"]: m for m in r.json()["members"]}
        assert members[rel.twin.id]["is_agent"] is True
        assert members[rel.twin.id]["agent_owner"]["username"] == "alice"
        assert members[alice.id]["is_agent"] is False and members[alice.id]["agent_owner"] is None


def test_agents_cannot_assign_twins(alice, project, client):
    rel = agents.create_twin(alice, "ci")
    other = agents.create_twin(alice, "other")
    project.roles.update(computable=False)
    us = f.UserStoryFactory(project=project, owner=alice, milestone=None,
                            status=f.UserStoryStatusFactory(project=project))
    task = f.TaskFactory(project=project, user_story=us, owner=alice, milestone=None,
                         status=f.TaskStatusFactory(project=project))
    _tok, plain = make_token(alice, ["read", "write"], allow_human=True, twin=rel)
    denied = "taiga_contrib_agenttokens.actor.AgentAssignDenied"

    def patch(url, data, **kw):
        return client.json.patch(url, json.dumps(data), **kw, **H(plain))

    for data in ({"assigned_to": rel.twin.id}, {"assigned_users": [other.twin.id]},
                 {"assigned_users": [alice.id, str(rel.twin.id)]}):
        r = patch(f"/api/v1/userstories/{us.id}", {**data, "version": us.version})
        assert r.status_code == 403 and r.json()["_error_type"] == denied, data
    r = patch(f"/api/v1/tasks/{task.id}", {"assigned_to": rel.twin.id, "version": task.version})
    assert r.status_code == 403 and r.json()["_error_type"] == denied
    r = client.json.post("/api/v1/userstories", json.dumps(
        {"project": project.id, "subject": "x", "assigned_users": [rel.twin.id]}), **H(plain))
    assert r.status_code == 403 and r.json()["_error_type"] == denied
    r = client.json.post("/api/v1/tasks", json.dumps(
        {"project": project.id, "user_story": us.id, "subject": "x", "assigned_to": other.twin.id}), **H(plain))
    assert r.status_code == 403 and r.json()["_error_type"] == denied
    r = client.post("/api/v1/tasks", f"project={project.id}&subject=x",
                    content_type="application/x-www-form-urlencoded", **H(plain))
    assert r.status_code == 403  # agents must send JSON when creating
    # people may: the person assigns the twin (human header)
    r = patch(f"/api/v1/userstories/{us.id}", {"assigned_users": [rel.twin.id], "assigned_to": rel.twin.id,
                                               "version": us.version}, HTTP_X_TAIGA_ACTOR="human")
    assert r.status_code == 200, r.content
    # the agent may keep an assigned twin while changing the other assignees, and assign people
    r = patch(f"/api/v1/userstories/{us.id}", {"assigned_users": [rel.twin.id, alice.id],
                                               "version": r.json()["version"]})
    assert r.status_code == 200, r.content
    assert set(r.json()["assigned_users"]) == {rel.twin.id, alice.id}
    r = patch(f"/api/v1/userstories/{us.id}", {"assigned_users": [rel.twin.id, other.twin.id],
                                               "version": r.json()["version"]})
    assert r.status_code == 403  # adding a second twin is not allowed
    r = patch(f"/api/v1/tasks/{task.id}", {"assigned_to": alice.id, "version": task.version})
    assert r.status_code == 200, r.content
