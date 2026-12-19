# taiga-auth

Authentication plugins for [Taiga](https://taiga.io) 6: sign in via OpenID Connect identity providers (e.g. [tine](https://www.tine-groupware.de)), local accounts with TOTP two-factor authentication, and scoped, revocable access tokens for scripts, integrations and agents. No patches to the Taiga core.

The plugins `mfa`, `oidcmulti` and `agenttokens` can be combined freely on top of `authcore` (`TAIGA_AUTH_PLUGINS`, same variable for backend and frontend). The UI is available in English and German (follows the Taiga user language).

## Features

### Single sign-on with several identity providers

The login starts with the email address. If its domain belongs to an identity provider, Taiga sends the user there; everybody else signs in with password and TOTP. Existing accounts in an IdP's domains are switched to SSO automatically and keep their username.

| Email first | Login at the IdP (here: tine) | Back in Taiga |
|---|---|---|
| ![Email step](docs/screenshots/01-login-email.png) | ![IdP login](docs/screenshots/02-sso-idp-login.png) | ![Signed in](docs/screenshots/03-sso-signed-in.png) |

- several IdPs at once, each with its email domains (home-realm discovery), PKCE, key rotation
- MFA check per IdP (`amr`/`acr` in the ID token, or contractually assured)
- accounts are assigned via the IdP's `sub`, never via the username; the email is used only for the first link (verified, IdP domain)
- new accounts (auto-provisioning or invitation) get `<prefix><preferred_username>`; the prefix is set per IdP (e.g. `partner-`)
- local login for IdP accounts only if allowed per user (default off); it is offered via the small *Sign in with password* link, the email step still sends to the IdP

| Password link (IdP account with local login allowed) | IdP settings (username prefix) | Login policy per user |
|---|---|---|
| ![Password link](docs/screenshots/10-password-link.png) | ![IdP admin](docs/screenshots/12-admin-idp.png) | ![Policy admin](docs/screenshots/13-admin-policy.png) |

### Local accounts with two-factor authentication

| Password | TOTP setup at the first login | Recovery codes |
|---|---|---|
| ![Password](docs/screenshots/05-login-password.png) | ![TOTP setup](docs/screenshots/06-totp-setup.png) | ![Recovery codes](docs/screenshots/07-recovery-codes.png) |

| Later logins | Settings: Security |
|---|---|
| ![TOTP code](docs/screenshots/08-login-totp.png) | ![Security settings](docs/screenshots/09-security-settings.png) |

- TOTP (RFC 6238) with replay protection, 10 one-time recovery codes, lockout with backoff
- the authenticator app shows the instance (`Taiga (<domain>)`)
- registration only via project invitation; Taiga's own login and public registration are disabled
- Django admin only with TOTP and only from configured networks

### Access tokens

![Access tokens](docs/screenshots/04-access-tokens.png)

- `tgat_…` tokens for the Taiga API: read or read/write, expiry, revocation, last use
- for yourself or for your agent accounts ("Your Name (Agent)"), so the history shows what an agent did
- creating a token needs a fresh proof (TOTP code, or an IdP login from the last 10 minutes)
- `/users`, token and admin endpoints are locked for tokens

### German

![German login](docs/screenshots/11-de-login.png)

## Packages

| Package | Contents |
|---|---|
| `core/` – `taiga_contrib_authcore` | login policy (`UserAuthPolicy`), `AuthPolicyMiddleware`, policy-aware JWT auth, `IdentityProvider`/`ExternalIdentity`, login method registry (`core/discover`), audit, admin, commands |
| `mfa/` – `taiga_contrib_mfa` | login type `local_mfa` (password + TOTP), recovery codes, lockout, invitation registration, admin login with TOTP |
| `oidc/` – `taiga_contrib_oidcmulti` | OIDC with several IdPs (code + PKCE), assignment via `(issuer, sub)`, MFA claim check, automatic assignment of existing accounts |
| `tokens/` – `taiga_contrib_agenttokens` | `tgat_…` tokens (scopes, paths, expiry, revocation), agent accounts |
| `front/taiga-auth/` | front core: login mask, registry for the method plugins, translations (always required) |
| `front/taiga-auth-mfa/`, `-oidc/`, `-tokens/` | front plugins: method "password" + "Security", method "idp", "Access tokens" |
| `deploy/` | Dockerfiles, lab (`deploy/lab`), tools |

## Images

CI (`.github/workflows/ci.yml`) builds both images, runs the unit tests (including every plugin combination), the translation checks and the Django system checks, and publishes on `main` and on version tags:

| Image | Tags |
|---|---|
| `ghcr.io/ecclesias-de/taiga-auth-back` (taiga-back + taiga-async) | `main`, `sha-<commit>`, `X.Y.Z` (tag `vX.Y.Z`) |
| `ghcr.io/ecclesias-de/taiga-auth-front` | same |

Upstream versions: `deploy/versions.env`. Kubernetes: the [taiga-chart](https://github.com/ecclesias-de/taiga-chart) has a `taigaAuth` values block; operations guide in `docs/BETRIEB.md`.

## Lab

```sh
make images           # taiga-back from a pinned commit + plugins, taiga-front + plugins
make lab-up           # Taiga, two tine instances, mock IdP, Mailpit (staged start)
make lab-seed         # tine users/RP, Taiga admin/IdPs/project
make lab-test         # pytest (plugins, incl. plugin matrix) + Playwright E2E
make lab-test-matrix  # E2E for every plugin combination
./deploy/lab/bootstrap/screenshots.sh   # regenerate docs/screenshots
make lab-down         # everything including volumes
```

Docs: `docs/BETRIEB.md` (Kubernetes, rollout, rollback), `docs/OFFENE_FRAGEN.md` (open decisions), `docs/STATUS.md`, `docs/BEFUNDE.md`, `docs/UPSTREAM.md`.

License: MPL-2.0 (`LICENSE`), like Taiga.

<img src="https://erzbistum-hamburg.de/_layout/EBHH_Logo_hoch.png" alt="erzbistum-hamburg logo" width="200"/></br>
Mit freundlicher Unterstützung vom Erzbistum Hamburg
