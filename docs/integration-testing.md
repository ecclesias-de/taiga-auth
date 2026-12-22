# Integration tests against the lab

The Docker lab runs Taiga with all taiga-auth plugins, two tine instances as identity providers, a mock IdP and Mailpit. Agents are switched on. Use it to test clients such as an MCP server against a real Taiga.

## Start

```sh
make images          # Taiga images with the plugins (first time and after code changes)
make lab-up lab-seed # start, then bootstrap tine A/B and Taiga (idempotent)
make lab-ps          # status
make lab-down        # stop and delete everything
```

| Host (lab network only) | |
|---|---|
| `http://taiga.test` | Taiga (API: `/api/v1`) |
| `http://tine-a.test` | tine A, IdP for `intern.test` (users `alice`, `agent-owner`) |
| `http://tine-b.test` | tine B, IdP for `partner.test` (user `bob`) |
| `mailpit` | mails |

Passwords and secrets are in `deploy/lab/.env.lab`, created with random values at the first `make lab-up` (from `.env.lab.example`, not in the repo). The hosts exist only in the Docker network `taiga-auth-lab`, so run the client in a container in this network. Agent requests are only accepted from `TAIGA_AUTH_AGENT_NETWORKS`, which is `172.16.0.0/12` (the Docker networks) in the lab. `LAB_AGENT_NETWORKS` overrides it, e.g. to make one container (a central MCP server) the only agent gateway:

```sh
cd deploy/lab && LAB_AGENT_NETWORKS=172.18.0.19/32 docker compose --env-file .env.lab up -d taiga-back taiga-async
./bootstrap/wait-taiga.sh   # and back: the same without LAB_AGENT_NETWORKS
```

## Agent with a token

```sh
TOKEN=$(./deploy/lab/bootstrap/agent-token.sh mcp-tester mcp write agent)
```

- Creates the local account `mcp-tester` if it is missing and makes it a member of the project "Lab" (role "Back").
- Creates its agent `mcp-tester-agent-mcp`, which joins "Lab" with the agent role.
- Prints a token that acts only as the agent (`write`, 7 days).
- Arguments: `[user] [agent] [read|write] [agent|both|human] [days]`. With `both` the token acts as the agent without header and as the user with `X-Taiga-Actor: human`.

Notes for test setups:

- The project "Lab" has epics enabled; its agent role (default agent role, created by taiga-auth) already has `view_epics`.
- An agent joins a project only through its person. For a second agent, create another user (`agent-token.sh other-user mcp`); adding an agent account as a member by hand does not work (taiga-auth removes memberships whose person is not a member).
- `GET /api/v1/users/me` with the token returns the agent (its `id` and `username`), `is_agent: true` and what the token may act as (`access_token.actors`).
- Run management commands as the user `taiga` (`docker compose exec -u taiga taiga-back ...`): files they create in the media volume must belong to `taiga`, else Taiga can't store attachments anymore.
- taigactl (the Taiga MCP) has its integration test against this lab, including its central mode with mcp-auth-proxy (`tests/integration/lab.sh` in its repo).

Check it:

```sh
docker run --rm --network taiga-auth-lab curlimages/curl:8.11.1 -s \
  -H "Authorization: Bearer $TOKEN" http://taiga.test/api/v1/projects
```

Run the client the same way, e.g. `docker run --rm --network taiga-auth-lab -e TAIGA_URL=http://taiga.test -e TAIGA_TOKEN="$TOKEN" <mcp image>`. Changes made with the token show up in Taiga's history under "mcp-tester (Agent: mcp)", with the [history marker](agents.md#history-marker) in the history API.

## Through the UI

The lab is meant for the Playwright tests in `deploy/lab/e2e` (`make lab-test`); they run in a container in the same network. To try the UI yourself, map `taiga.test`, `tine-a.test` and `tine-b.test` to the gateway containers (e.g. publish their ports in a compose override and add the names to `/etc/hosts`). Then sign in as `alice@intern.test` (SSO with tine A), add an agent on "Access tokens" and create a token. This needs a fresh SSO login.

## Exchanged tokens (mode B)

tine does not offer the token exchange (RFC 8693) yet, so the lab cannot issue tokens with `act`. The unit tests cover mode B with a test IdP (`tokens/tests_tokens/test_agents.py`, `exchange`).
