# Access tokens

Plugin `agenttokens` (backend `taiga_contrib_agenttokens`, front `taiga-auth-tokens`, settings page "Access tokens"). Tokens for scripts, integrations and agents, e.g. taiga-mcp. Agents with their own accounts: [agents.md](agents.md).

![Access tokens](screenshots/04-access-tokens.png)

## Tokens

- Format `tgat_<prefix>_<secret>` (256-bit secret). Only a SHA-256 hash is stored; the plaintext is shown once.
- Every token belongs to the person who created it and acts with that person's rights in Taiga, unless it acts as one of the person's [agents](agents.md).
- When creating a token the person chooses who may act with it (only with agents switched on). The info button next to the choice shows this help:

  > **Me:** for scripts and fixed processes that work on your behalf.
  > **An agent:** for AI agents. Entries appear under your agent. Choose this for every token used by an agent or an MCP server.
  > **Me or an agent:** only for components you trust to decide correctly themselves, e.g. a workflow step that enters a reviewed text as you after your approval. Without the `X-Taiga-Actor` header such a token acts as the agent.

  A token that may act as an agent always acts as the agent when the header is missing: a forgotten header never writes in the person's name.
- Permission `read` (GET/HEAD/OPTIONS) or `read` + `write`.
- Expiry required: at most `TAIGA_AUTH_TOKEN_MAX_DAYS` (90), tokens that may act as an agent at most `TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS` (30).
- Revocable in the UI and in the Django admin; last use (time, IP) is shown.
- Optional via the API: `allowed_paths` (narrows the paths further), `allowed_project_ids` (best effort; detail URLs cannot be checked without loading objects, the real boundary is Taiga's membership).

```sh
curl -H "Authorization: Bearer tgat_…" https://taiga.example.org/api/v1/userstories?project=1
```

## Creating a token needs a fresh proof

- local accounts: the current TOTP code,
- IdP accounts: an IdP login from the last 10 minutes (button "Sign in again with company login", `prompt=login&max_age=0`; the IdP must honor it and send the real `auth_time`),
- breakglass and agent accounts: no tokens.

## What tokens may do

Allowed paths (`rules.py`):

| Path | Methods |
|---|---|
| `/api/v1/userstories…`, `/api/v1/tasks…` (incl. attachments), `/api/v1/history/userstory…`, `/api/v1/history/task…` | all (scope `write` needed for writes) |
| `/api/v1/projects…`, statuses, custom attributes, milestones, `/api/v1/epics…`, search, resolver | read only |
| exactly `/api/v1/users/me` | read only: the user the request acts as (the agent, or the person with `X-Taiga-Actor: human`), plus `is_agent`, `agent_owner` and `access_token.actors` ([agents](agents.md#facts-for-mcp-servers)). MCP servers get the agent's id here. |

Always locked, also with `allowed_paths`: everything else under `/users`, `/memberships`, `/roles`, `/auth*`, the token and agent endpoints, invitations, applications, webhooks, importer/exporter, `/admin`. `allowed_paths` narrows the list; `/api/v1/users/me` must be named exactly to stay allowed.

Agent requests may not move a user story or task to another project (`PATCH`/`PUT` with another `project` → 403 `AgentMoveDenied`) and may not assign agents (`assigned_to`/`assigned_users` → 403 `AgentAssignDenied`). Creating or changing stories and tasks needs a JSON body there.

## Networks

`TAIGA_AUTH_TOKEN_NETWORKS` (optional) restricts requests that act as the person to these networks, e.g. office and CI. Agent requests are always restricted to `TAIGA_AUTH_AGENT_NETWORKS` ([agents](agents.md)).

## Audit

`token_created`, `token_revoked`, `token_used` (at most hourly per token), `token_denied` (wrong network, unknown agent, invalid exchanged token), `agent_request` (every write as or via an agent).

## API

Under `/api/v1/auth-ext/tokens/`, only with a Taiga login (not with tokens):

| | |
|---|---|
| `GET /` | own tokens, own agents, limits, proof mode |
| `POST /` | `{name, scopes, expires_in_days, act_as: human\|agent\|both, twin_id \| new_twin_name, totp_code}` → token incl. plaintext (`default_actor` is ignored: always `agent` if the token has an agent) |
| `POST /<id>/revoke` | revoke |
