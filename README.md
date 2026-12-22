# taiga-auth

Authentication plugins for [Taiga](https://taiga.io) 6, without patches to the Taiga core:

- **Single sign-on** with several OpenID Connect identity providers (e.g. [tine](https://www.tine-groupware.de))
- **Local accounts with TOTP** two-factor authentication
- **Access tokens** for scripts, integrations and agents
- **Agents**: separate accounts per person for AI agents, never more rights than their person, visible in Taiga's history

English and German UI (follows the Taiga user language). Docker images on ghcr.io, Helm values in the [taiga-chart](https://github.com/ecclesias-de/taiga-chart).

## Single sign-on

The login starts with the email address; its domain decides whether Taiga sends the user to an identity provider or asks for password and TOTP. Several IdPs at once, PKCE, MFA check per IdP, accounts assigned via the IdP's `sub`. Existing accounts in an IdP's domains switch to SSO automatically and keep their username. → [docs/sso.md](docs/sso.md)

| Email first | Login at the IdP | Back in Taiga |
|---|---|---|
| ![Email step](docs/screenshots/01-login-email.png) | ![IdP login](docs/screenshots/02-sso-idp-login.png) | ![Signed in](docs/screenshots/03-sso-signed-in.png) |

## Local accounts with TOTP

Password plus TOTP (RFC 6238), setup at the first login, recovery codes, lockout. Registration only via project invitation; the Django admin only with TOTP and from configured networks. → [docs/mfa.md](docs/mfa.md)

| TOTP setup | Recovery codes |
|---|---|
| ![TOTP setup](docs/screenshots/06-totp-setup.png) | ![Recovery codes](docs/screenshots/07-recovery-codes.png) |

## Access tokens and agents

Scoped, expiring, revocable `tgat_…` tokens; creating one needs a fresh TOTP code or IdP login. A token acts as its person or as one of the person's agents (`X-Taiga-Actor: human | agent`). Agents join their person's projects automatically with the project's agent role, project admins restrict them via that role, and agent requests are only accepted from the agent gateway. Short-lived tokens from an IdP's token exchange (RFC 8693, `act` claim) are supported as well. → [docs/tokens.md](docs/tokens.md), [docs/agents.md](docs/agents.md)

| Access tokens and agents | Agent in the history | Project admin: agents |
|---|---|---|
| ![Access tokens](docs/screenshots/04-access-tokens.png) | ![Agent history](docs/screenshots/14-agent-history.png) | ![Project agents](docs/screenshots/15-project-agents.png) |

## Installation

| Image | |
|---|---|
| `ghcr.io/ecclesias-de/taiga-auth-back` | taiga-back + taiga-async with the plugins |
| `ghcr.io/ecclesias-de/taiga-auth-front` | taiga-front with the plugins |

Tags `X.Y.Z` (releases, from git tags `vX.Y.Z`, never overwritten) and `main` (moving, latest commit on main; labs and test clusters only). Configuration via `TAIGA_AUTH_*` environment variables (taiga-chart: `taigaAuth` values), rollout and rollback: [docs/operations.md](docs/operations.md).

The plugins `mfa`, `oidcmulti` and `agenttokens` can be combined freely on top of `authcore` (`TAIGA_AUTH_PLUGINS`, same value for back and front).

| Package | |
|---|---|
| `core/` `taiga_contrib_authcore` | login policy per account, middleware, policy-aware JWT, identity providers, audit, admin, commands |
| `mfa/` `taiga_contrib_mfa` | password + TOTP, recovery codes, lockout, invitation registration, admin login with TOTP |
| `oidc/` `taiga_contrib_oidcmulti` | OIDC with several IdPs |
| `tokens/` `taiga_contrib_agenttokens` | access tokens, agents, exchanged IdP tokens |
| `front/` | front plugins `taiga-auth` (login mask, always on), `-mfa`, `-oidc`, `-tokens` |

## Development

```sh
make images           # taiga-back from a pinned commit + plugins, taiga-front + plugins
make lab-up lab-seed  # Taiga, two tine instances, mock IdP, Mailpit
make lab-test         # unit tests (incl. every plugin combination) + Playwright E2E
make lab-test-matrix  # E2E for every plugin combination
```

CI (GitHub Actions) builds the images, runs the unit tests, translation and system checks, and publishes the images. Testing clients (e.g. an MCP server) against the lab: [docs/integration-testing.md](docs/integration-testing.md). Changes: [CHANGELOG.md](CHANGELOG.md), [status](docs/status.md).

License: MPL-2.0, like Taiga.

<img src="https://erzbistum-hamburg.de/_layout/EBHH_Logo_hoch.png" alt="erzbistum-hamburg logo" width="200"/></br>
Mit freundlicher Unterstützung vom Erzbistum Hamburg
