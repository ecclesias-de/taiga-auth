# Agents

Plugin `agenttokens`, switched on with `TAIGA_AUTH_AGENTS=True`. An agent is a separate Taiga account of a person, e.g. "Alice Intern (Agent: assistant)", so that the history shows what an AI agent did and on whose behalf, and so that agents can be restricted per project.

| Agent writes, Taiga shows the agent | Project admin: agents of the project |
|---|---|
| ![Agent history](screenshots/14-agent-history.png) | ![Project agents](screenshots/15-project-agents.png) |

## An agent stands for a kind of agent

An agent account stands for **one kind of agent** of a person, e.g. a coding agent, a workflow agent in a service, or a personal assistant. It does **not** stand for a device or an installation: whether the coding agent ran on the laptop or on a server is recorded in `X-Agent-Session` and in the audit log, not by a separate account. With exchanged tokens (mode B) `act.sub` is the stable identifier of this kind (in Tine: the field "Actor" of the relying party, e.g. `coding` or `chat`; "Self" means no agent and no `act`), not of a session or machine.

## Agents of a person

- Created by the person on the "Access tokens" page ("Add agent", or "new agent …" while creating a token), only when needed. At most `TAIGA_AUTH_AGENT_MAX_TWINS` (5) per person.
- Username `<username>-agent-<name>`, display name `First Last (Agent: <name>)`, avatar = the person's photo (or initials) with a robot badge. Name and avatar follow the person's profile.
- Policy `service`: no interactive login, no password. Never a project admin.
- Removing an agent deactivates the account (its changes stay visible), revokes its tokens and removes its memberships. Adding an agent with the same name later reactivates it.
- Deactivating the person deactivates the agents.

## Projects and roles

- Every project has an **agent role** (created as "Agent": view everything; add, change and comment user stories, tasks, issues and wiki pages; no epics, no delete, no admin rights). Existing agent roles keep their permissions. The project admin may pick another role as the **default agent role** (project settings → Agents) and restrict agents via this role.
- An agent is a member of **every project of its person**, with the default agent role. It joins and leaves together with its person.
- Project admins may move a single agent to another role on the Members page, or remove it: a removed agent is not added again automatically ("excluded"); "Add again" on the Agents page or a new invitation brings it back.
- **An agent never gets administrative permissions** (decided 21.12.2026), also if its person is project admin. Its membership never has `is_admin`, and a role containing one of Taiga's administrative permissions (`ADMINS_PERMISSIONS`: `modify_project`, `delete_project`, `add_member`, `remove_member`, `admin_project_values`, `admin_roles`) suspends the agent, like the subset rule below. Taiga's UI cannot put these into roles, its role API can. The Agents page refuses such a role as default agent role. Reason: `modify_project` would allow setting project tags such as `private-ai`.
- **An agent never gets more rights than its person.** Its role must be a subset of the person's rights in the project (an admin counts as all rights). Otherwise its membership is *suspended* (removed and remembered, including a role set by an admin) until the rule holds again. This is checked whenever memberships or roles change.
- If the default agent role is deleted, the role its members are moved to becomes the new default.

## Acting as the person or as an agent

A token belongs to the person. When it is created, the person decides who may act with it: the person, one agent, or both ([help text](tokens.md#tokens)). Per request:

```http
Authorization: Bearer tgat_…
X-Taiga-Actor: agent          # or: human (absent: agent if the token may act as an agent)
X-Agent-Session: 7f3c…        # optional, recorded for agent requests
X-Agent-Model: <model>        # optional, recorded for agent requests
```

- `agent`: the request runs as the agent account; Taiga's history shows the agent.
- `human`: the request runs as the person. With a token that came from the agent gateway on behalf of an agent (mode B), the records stay recognizable: see "history marker".
- Without the header a token that may act as an agent acts as the agent, also if it may act as the person: a forgotten header never writes in the person's name. A token for the person only acts as the person.
- An identity the token does not allow (e.g. `human` with an agent-only token, or `agent` with a token for the person only) → 403 with `_error_type` `taiga_contrib_agenttokens.actor.ActorNotAllowed` (the message is translated, the type is stable). An unknown value → 403.
- **Agent requests are only accepted from `TAIGA_AUTH_AGENT_NETWORKS`** (the agent gateway). A token that leaks from the gateway cannot be used as an agent elsewhere; and the gateway is where the rules for agents (which tickets an agent may see, protection levels) are enforced.

## Two ways to authenticate agents

**Mode A – access tokens (`tgat_…`).** As above. Tokens that may act as an agent expire after at most `TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS` (30). `TAIGA_AUTH_AGENT_STATIC_TOKENS=False` switches this mode off.

**Mode B – exchanged IdP tokens (RFC 8693).** The gateway exchanges the person's IdP token for a short-lived access token of the IdP with an `act` claim (who acts) and sends it to Taiga. Configuration: `TAIGA_AUTH_EXCHANGE_IDPS=<idp slug>`, `TAIGA_AUTH_EXCHANGE_AUDIENCE=<taiga url>`.

| Claim | Rule |
|---|---|
| `iss`, signature, `exp` | an IdP from `TAIGA_AUTH_EXCHANGE_IDPS`, via its JWKS |
| `aud` | contains `TAIGA_AUTH_EXCHANGE_AUDIENCE` |
| `sub` | the person, via the SSO identity `(IdP, sub)`; the account must have policy `idp` with this IdP |
| `scope` | `taiga:read`, for writes `taiga:write` |
| `act.sub` | the agent: the person's agent whose *gateway identifier* equals `act.sub`; created automatically if there is none (`TAIGA_AUTH_EXCHANGE_AUTO_CREATE_TWINS`) |

With `act`: the default actor is `agent`, `X-Taiga-Actor: human` acts as the person "via agent". Without `act`: the person (like an access token). Both modes can be used at the same time.

## Operating rules

Rules for the operation of agents that taiga-auth does not enforce itself:

- The token of an MCP server for agents may only act as the agent ("An agent").
- Only a trusted component gets a token for "Me or an agent": a deterministic workflow step after an approval, later the agent gateway.
- Mode A stays available. Agents move to exchanged tokens (mode B) once the gateway and the token exchange at the IdP run.
- Protection levels of projects or tickets for AI (e.g. `public-ai`, `contracted-ai`, `private-ai`) are enforced by the MCP server, not by taiga-auth.

## Facts for MCP servers

- **Who am I:** `GET /api/v1/users/me` returns the user the request acts as; the agent's `id` and `username` without header or with `X-Taiga-Actor: agent`. taiga-auth adds:
  - `is_agent` (true for agent accounts) and `agent_owner` (`{id, username, full_name}` of the person, else `null`);
  - `access_token` (only for requests with a token): `{"type": "access_token"|"exchanged", "actor": "agent"|"human", "actors": [...], "scopes": [...]}`. `actors` lists what the token may act as. A central MCP server that receives tokens from its clients should refuse tokens whose `actors` contain `"human"`: such a token works as the person from everywhere (`TAIGA_AUTH_TOKEN_NETWORKS`), bypassing the MCP server. Exchanged tokens with `act` list `["agent", "human"]` (the person "via agent").
  - Older taiga-auth versions lack these fields; treat a missing field as "unknown" and refuse (fail safe).
- **Is this user an agent:** project details (`/api/v1/projects/<id>`, `/api/v1/projects/by_slug`) mark every entry of `members` with `is_agent` and `agent_owner`. Do not guess from names or role slugs.
- **Joining projects:** an agent becomes a member of a project only through its person: it is a member of every project its person is a member of (default agent role), and leaves with the person. An admin cannot add an agent to a project its person is not in (the membership is removed again); an admin can only change its role or remove it.
- **Epics:** read only for tokens (`/api/v1/epics…`). Story paths cannot change epic links: Taiga ignores `epics` in story writes, and `epic_id` when creating stories. Story tags never change the project's own tags (`project.tags`), only Taiga's list of tag colours.
- **Moving:** agent requests cannot move stories or tasks to another project (`AgentMoveDenied`).
- **Assignment:** agents are project members, so people can assign them to user stories and tasks (`assigned_to`, `assigned_users`) like any member. Agent requests cannot assign agents (any agent, also their own): creating or changing a story or task with an agent in `assigned_to`/`assigned_users` that was not assigned before → 403 `taiga_contrib_agenttokens.actor.AgentAssignDenied`. Agents already assigned may stay in the list. Agent requests must send JSON when creating or changing stories and tasks. Note: Taiga checks `assigned_to` against the memberships, but accepts any user in `assigned_users`, also non-members (and suspended or excluded agents).
- **Admin rights:** never, see "Projects and roles": a role with an administrative permission suspends the agent.

## History marker

Every Taiga history entry (changes and comments) made with a token as an agent, or as the person via an agent, carries an extra key in its user data (returned by the history API):

```json
"user": {"pk": 12, "name": "Alice Intern", "taiga_auth":
         {"actor": "human", "owner": "alice", "twin": "assistant", "via": "agent:assistant",
          "session": "7f3c…", "model": "…"}}
```

Taiga's UI does not show this key; the history API and the audit log (`agent_request`, every write) do.

## Mails

Agents get no Taiga notifications by default (`TAIGA_AUTH_AGENT_MAIL=off`). Per agent the person can choose: no mails, to the person (plus address `alice+agent-<name>@domain`, `TAIGA_AUTH_AGENT_MAIL_TEMPLATE`), or any address. Taiga needs a distinct address per account, so "to the person" uses the plus address.

## Switching agents off

`TAIGA_AUTH_AGENTS=False`, then `manage.py agenttokens_sync`: agent accounts are deactivated, agent requests are refused, memberships and roles stay for re-enabling. Switching on again: `agenttokens_sync` creates missing agent roles and reactivates the agents.

## API

Under `/api/v1/auth-ext/tokens/`, only with a Taiga login:

| | |
|---|---|
| `GET twins/`, `POST twins/` `{name}` | own agents (with projects and state) / add an agent |
| `PATCH twins/<id>` | `{mail_mode: ""\|off\|owner\|custom, email, act_id}` |
| `POST twins/<id>/deactivate` | remove an agent |
| `GET\|PUT projects/<id>/agents` | project admins: agents of the project, `{default_role_id}` |
| `POST projects/<id>/agents/<twin>/restore` | project admins: add an excluded agent again |

Commands: `agenttokens_sync` (roles, memberships, account states), `agenttokens_create_twin <user> [<name>]`. Run them as the user of the Taiga process (e.g. `docker exec -u taiga`), they write avatar files to the media volume. System checks: `agenttokens.E001` (agents without networks), `E002`/`E003` (mode B configuration), `W001` (unknown exchange IdP), `W002` (projects without agent role).
