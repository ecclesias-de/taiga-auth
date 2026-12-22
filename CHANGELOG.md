# Changelog

## Unreleased

## 1.6.0 - 2026-12-22

First versioned release (git tag `v1.6.0`, images `:1.6.0`).

### Changed
- Images: a push to main publishes only `:main`; versions come from git tags `vX.Y.Z` as `:X.Y.Z` and are never overwritten. No more `sha-<commit>` tags.
- **Agents never get administrative permissions.** A role with one of Taiga's admin permissions (`modify_project`, `delete_project`, `add_member`, `remove_member`, `admin_project_values`, `admin_roles`) suspends the agent, also if its person is project admin. Existing roles with admin permissions suspend the affected agents after the update (at the next role/membership change or `manage.py agenttokens_sync`). The Agents page refuses such a role as default agent role.
- The agent role created for new projects no longer has `add_epic`, `modify_epic`, `comment_epic`. Existing agent roles are unchanged.
- Lab: project "Lab" has epics enabled; its agent role comes from taiga-auth.
- **Tokens that may act as an agent act as the agent without `X-Taiga-Actor` header**, also if they may act as the person ("Me or an agent"). The default can no longer be chosen; `default_actor` in `POST /api/v1/auth-ext/tokens/` is ignored. Migration `agenttokens 0005` switches existing tokens with default "human" to "agent". Clients that relied on acting as the person without header must send `X-Taiga-Actor: human`.

### Added
- `GET /api/v1/users/me` has `is_agent`, `agent_owner` and, for token requests, `access_token` (`type`, `actor`, `actors`, `scopes`); project details mark `members[]` with `is_agent` and `agent_owner`. MCP servers recognise agents and tokens that may act as the person.
- Lab: `LAB_AGENT_NETWORKS` overrides the agent networks (integration test of a central MCP server as the only agent gateway).
- Agent requests cannot assign agents to user stories or tasks (403 `AgentAssignDenied`); agents already assigned may stay. Agent requests creating stories or tasks must send JSON.
- Tokens may read `GET /api/v1/users/me` (the user the request acts as) and `/api/v1/epics…` (read only).
- Agent requests cannot move user stories or tasks to another project (403 `AgentMoveDenied`).
- 403 for an identity the token does not allow has the stable `_error_type` `taiga_contrib_agenttokens.actor.ActorNotAllowed`.
- Lab secrets are no longer in the repo: `make lab-up` creates `deploy/lab/.env.lab` from `deploy/lab/.env.lab.example` with random values (`make lab-env`).
- Info button with a help text next to "Acts as" on the access tokens page.
- `deploy/lab/bootstrap/agent-token.sh` and `docs/integration-testing.md`: agent tokens for integration tests against the lab.
- Docs: an agent stands for a kind of agent, operating rules, facts for MCP servers (assignment, admin permissions).

## 2026-12-19
- Agents per person, project agent role, subset rule, actor header, gateway networks, exchanged IdP tokens (RFC 8693), history marker ([docs/agents.md](docs/agents.md)).
