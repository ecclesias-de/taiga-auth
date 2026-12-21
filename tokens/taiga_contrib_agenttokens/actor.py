"""Actor selection shared by both token types (tgat tokens and exchanged IdP tokens).

    X-Taiga-Actor: human | agent      (absent: the token's default)
    X-Agent-Session, X-Agent-Model    (optional, only taken from AGENT_NETWORKS; audit + history)

Agent requests (acting as a twin, or as the human via an agent) are accepted only from
TAIGA_AUTH_AGENT_NETWORKS (the MCP gateway). Human requests with a token only from
TAIGA_AUTH_TOKEN_NETWORKS if that is set.
"""
import json
import re

from django.utils.translation import gettext_lazy as _

from taiga.base import exceptions as exc
from taiga_contrib_authcore import audit, conf
from taiga_contrib_authcore.netutil import client_ip, in_networks

from . import agents, context

HUMAN, AGENT = "human", "agent"
READ_METHODS = ("GET", "HEAD", "OPTIONS")
_ITEM_DETAIL = re.compile(r"^/api/v1/(userstories|tasks)/(\d+)/?$")


class ActorNotAllowed(exc.PermissionDenied):
    """403 with the language-independent _error_type "taiga_contrib_agenttokens.actor.ActorNotAllowed"."""


def not_allowed(actor):
    return ActorNotAllowed(_("This token may not act as %(actor)s.") % {"actor": actor})


class AgentMoveDenied(exc.PermissionDenied):
    """Agents may not move user stories or tasks to another project (protection levels follow the project)."""


def check_no_project_move(raw):
    """Agent requests: PUT/PATCH on a story/task detail must not change its project (Taiga moves
    stories with `project`). The body must be JSON so that this can be checked."""
    m = _ITEM_DETAIL.match(raw.path)
    if m is None or raw.method.upper() not in ("PUT", "PATCH"):
        return
    if not raw.META.get("CONTENT_TYPE", "").startswith("application/json"):
        raise AgentMoveDenied(_("Agent requests must send JSON here."))
    try:
        data = json.loads(raw.body or b"{}")
    except ValueError:
        return  # Taiga answers 400 itself
    if not isinstance(data, dict) or data.get("project") in (None, ""):
        return
    from taiga.projects.tasks.models import Task
    from taiga.projects.userstories.models import UserStory
    model = UserStory if m.group(1) == "userstories" else Task
    current = model.objects.filter(pk=int(m.group(2))).values_list("project_id", flat=True).first()
    if current is not None and str(data["project"]) != str(current):
        raise AgentMoveDenied(_("Agents may not move items to another project."))


def requested_actor(raw, default):
    value = raw.META.get("HTTP_X_TAIGA_ACTOR", "").strip().lower()
    if not value:
        return default
    if value not in (HUMAN, AGENT):
        raise exc.PermissionDenied(_("Unknown X-Taiga-Actor (human or agent)."))
    return value


def _header(raw, name, limit=200):
    v = raw.META.get(name, "")
    if isinstance(v, bytes):
        v = v.decode("latin-1")
    return v.strip()[:limit] or None


def check_networks(request, user, agentic, kind):
    ip = client_ip(request)
    if agentic:
        if not in_networks(ip, conf.get("AGENT_NETWORKS")):
            audit.record("token_denied", request=request, user=user, success=False, method=kind,
                         reason="agent_network")
            raise exc.PermissionDenied(_("Agent requests are only accepted from the agent gateway."))
    else:
        nets = conf.get("TOKEN_NETWORKS")
        if nets and not in_networks(ip, nets):
            audit.record("token_denied", request=request, user=user, success=False, method=kind,
                         reason="token_network")
            raise exc.PermissionDenied(_("Token requests are not accepted from this network."))


def bind(request, raw, *, acting, owner, rel, actor, via_agent, kind, token_label):
    """Records who acts (context for the history marker) and audits agent write requests."""
    agentic = actor == AGENT or via_agent
    info = {
        "user_id": acting.pk, "actor": actor, "owner": owner.username,
        "twin": rel.name if rel is not None else None,
        "via": f"agent:{rel.name}" if (via_agent and rel is not None) else ("agent" if via_agent else None),
        "session": _header(raw, "HTTP_X_AGENT_SESSION") if agentic else None,
        "model": _header(raw, "HTTP_X_AGENT_MODEL") if agentic else None,
        "token": token_label, "kind": kind,
    }
    context.set_actor(info)
    if agentic:
        check_no_project_move(raw)
    if agentic and raw.method.upper() not in READ_METHODS:
        audit.record("agent_request", request=request, user=acting, method=kind, http_method=raw.method.upper(),
                     path=raw.path[:300], actor=actor, owner=owner.username, twin=info["twin"], via=info["via"],
                     session=info["session"], model=info["model"], token=token_label)
    return info


def twin_usable(rel):
    return rel is not None and agents.enabled() and rel.active and rel.twin.is_active and rel.owner.is_active
