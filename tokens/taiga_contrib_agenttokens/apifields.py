"""Extra fields in a few Taiga API responses, so that clients (MCP servers) can tell agents apart
without guessing from names. Added by AgentContextMiddleware to successful JSON GET responses:

    GET /api/v1/users/me
        is_agent       true for agent accounts (twins)
        agent_owner    {"id", "username", "full_name"} of the twin's person, else null
        access_token   only for requests with an access token or an exchanged IdP token:
                       {"type": "access_token"|"exchanged", "actor": "agent"|"human",
                        "actors": [...], "scopes": [...]}
                       actors = what the token may act as; "human" means it can act as the person
    GET /api/v1/projects/<id>, /api/v1/projects/by_slug
        members[].is_agent, members[].agent_owner

Taiga's own fields are left unchanged; the fields are added for every caller (also the web UI).
"""
import json
import re

ME = re.compile(r"^/api/v1/users/me/?$")
PROJECT = re.compile(r"^/api/v1/projects/(\d+|by_slug)/?$")


def _applies(request, response):
    if request.method != "GET" or response.status_code != 200 or getattr(response, "streaming", False):
        return None
    if not response.get("Content-Type", "").startswith("application/json") or response.get("Content-Encoding"):
        return None
    if ME.match(request.path):
        return "me"
    if PROJECT.match(request.path):
        return "project"
    return None


def _owner_fields(entry, owners):
    owner = owners.get(entry.get("id")) if isinstance(entry, dict) else None
    entry["is_agent"] = owner is not None
    entry["agent_owner"] = owner


def augment(request, response, actor_info):
    kind = _applies(request, response)
    if kind is None:
        return response
    try:
        data = json.loads(response.content)
    except ValueError:
        return response
    if not isinstance(data, dict):
        return response
    from . import agents
    if kind == "me":
        _owner_fields(data, agents.twin_owners([data.get("id")]))
        if actor_info and actor_info.get("user_id") == data.get("id"):
            data["access_token"] = {
                "type": "exchanged" if actor_info.get("kind") == "exchange" else "access_token",
                "actor": actor_info.get("actor"),
                "actors": actor_info.get("actors") or [],
                "scopes": actor_info.get("scopes") or [],
            }
    else:
        members = data.get("members")
        if not isinstance(members, list):
            return response
        owners = agents.twin_owners([m.get("id") for m in members if isinstance(m, dict)])
        for m in members:
            if isinstance(m, dict):
                _owner_fields(m, owners)
    response.content = json.dumps(data).encode()
    if response.has_header("Content-Length"):
        response["Content-Length"] = str(len(response.content))
    return response
