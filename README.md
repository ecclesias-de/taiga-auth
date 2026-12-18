# taiga-auth

Authentication for Taiga as plugins (no core patch): several OIDC IdPs, MFA for local accounts, access tokens for agents.
The plugins `mfa`, `oidcmulti` and `agenttokens` can be combined freely on top of `authcore` (`TAIGA_AUTH_PLUGINS`, same variable for back and front).
Concept: Nelius (Metaways), 15.12.2026 · Status: `docs/STATUS.md`

| Package | Contents |
|---|---|
| `core/` – `taiga_contrib_authcore` | login policy (`UserAuthPolicy`), `AuthPolicyMiddleware`, policy-aware JWT auth, `IdentityProvider`/`ExternalIdentity`, login method registry (`core/discover`), audit, admin, commands |
| `mfa/` – `taiga_contrib_mfa` | login type `local_mfa` (password + TOTP), recovery codes, lockout, invitation registration, admin login with TOTP |
| `oidc/` – `taiga_contrib_oidcmulti` | OIDC with several IdPs (code + PKCE), assignment via `(issuer, sub)`, MFA claim check |
| `tokens/` – `taiga_contrib_agenttokens` | `tgat_…` tokens (scopes, paths, expiry, revocation), twins "Name (Agent)" |
| `front/taiga-auth/` | front core: login mask + registry for the method plugins (always required) |
| `front/taiga-auth-mfa/`, `-oidc/`, `-tokens/` | front plugins: method "password" + "Security", method "idp", "Access tokens" |
| `deploy/` | Dockerfiles, `config.append.py`, lab (`deploy/lab`) |

```sh
make images      # taiga-back from a pinned commit + plugins, taiga-front + plugin
make lab-up      # Taiga, Tine A/B, mock IdP, Mailpit (staged start)
make lab-seed    # Tine users/RP, Taiga admin/IdPs/project
make lab-test    # pytest (plugins, incl. plugin matrix) + Playwright E2E (acceptance tests §7)
make lab-test-matrix  # E2E for every plugin combination
make lab-down    # everything including volumes
```

Docs: `docs/BEFUNDE.md` (verification of the concept), `docs/BETRIEB.md` (Kubernetes, rollout, rollback), `docs/UPSTREAM.md`, `docs/OFFENE_FRAGEN.md`.
## Images

CI (`.github/workflows/ci.yml`) builds both images, runs the unit tests (including the plugin matrix) and the Django system checks, and publishes on `main` and on version tags:

| Image | Tags |
|---|---|
| `ghcr.io/ecclesias-de/taiga-auth-back` (taiga-back + taiga-async) | `main`, `sha-<commit>`, `X.Y.Z` (tag `vX.Y.Z`) |
| `ghcr.io/ecclesias-de/taiga-auth-front` | same |

Upstream versions: `deploy/versions.env`. The E2E suite runs locally (`make lab-test`).

License: MPL-2.0 (`LICENSE`), like Taiga.
