# Operations: taiga-auth in Kubernetes

Status: 18.12.2026 · applies to taiga-back `ac6755f` (6.10.2-47, main 02.12.2026) and `taigaio/taiga-front:6.10.3`, see `deploy/versions.env`

## 1. Components

| Image | Build | Contents |
|---|---|---|
| `taiga-back` (+ `taiga-async`, same image) | `deploy/build-images.sh` (commit from `deploy/versions.env`) → `deploy/taiga-back/Dockerfile` (target `runtime`) | base: `taigaio/taiga-back` **built from a pinned commit** (the published `latest` image is from 07/2026 and lacks the invitation-token fix from 10/2026). Plus the packages `taiga-contrib-authcore`, `-mfa`, `-oidcmulti`, `-agenttokens` (pip, deps: `pyotp==2.9.0`, `authlib==1.9.11` → `joserfc`). `config.append.py` is appended to `settings/config.py`. |
| `taiga-front` | `deploy/taiga-front/build.sh` | `taigaio/taiga-front` + `/plugins/taiga-auth{,-mfa,-oidc,-tokens}/` (one pack manifest per plugin; `taiga-auth` = login mask + registry, always on; `-mfa` with vendored `qrcode-generator` 2.0.4; no CDN). In `conf.json.template`: `defaultLoginEnabled=false`, `loginFormType=local_mfa`, `publicRegisterEnabled=false`. `contribPlugins` is set **at container start** from `TAIGA_AUTH_PLUGINS`/`TAIGA_AUTH_ENABLED` (`/docker-entrypoint.d/29_taiga_auth.sh`). |
| Test image | target `test` | for CI only (`make lab-unit`) |

**Plugin model.** `authcore` (back) and `taiga-auth` (front) are always active. They own the login entry points (`POST /api/v1/auth-ext/core/discover`, `GET …/core/invitation/<token>`, `GET …/core/methods`) and the login mask. The method plugins hook in: in the backend via `taiga_contrib_authcore.registry.register_resolver()` (`oidcmulti` → `idp`, `mfa` → `password` as fallback), in the frontend via `window.taigaAuthPlugins.push(R => R.method(...))`. Any subset of `mfa`, `oidcmulti`, `agenttokens` works. `make lab-unit` runs the authcore tests for every subset, `make lab-test-matrix` the E2E tests.

Published images: `ghcr.io/ecclesias-de/taiga-auth-back` and `ghcr.io/ecclesias-de/taiga-auth-front` (GitHub Actions, tags `main`, `sha-<commit>`, `X.Y.Z`; see README). In deployments, pin `sha-…` or `X.Y.Z`, not `main`.

## 2. Configuration (environment of taiga-back **and** taiga-async)

| Variable | Production | Meaning |
|---|---|---|
| `TAIGA_AUTH_ENABLED` | `True` | `False` = Taiga unchanged (rollback, §6) |
| `TAIGA_AUTH_PLUGINS` | `mfa,oidcmulti,agenttokens` | any subset; set the **same value on taiga-front** (it selects the front plugins). Without `mfa`: no local logins, no Django admin (OFFENE_FRAGEN #12). Without `mfa` and `oidcmulti`: nobody can sign in (system check `authcore.W010`) |
| `TAIGA_AUTH_ENC_KEY` | **Secret** | Fernet key(s), comma-separated, first = current. Generate: `python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"` |
| `TAIGA_AUTH_TRUSTED_PROXIES` | pod CIDR of the ingress/gateway | only from there is `X-Forwarded-For` evaluated (client IP for MFA tickets, lockout, breakglass, audit) |
| `TAIGA_AUTH_BREAKGLASS_NETWORKS` | admin VPN/office network | breakglass logins only from here |
| `TAIGA_AUTH_ADMIN_NETWORKS` | (empty = breakglass networks) | `/admin/` is only reachable from here (404 otherwise) |
| `TAIGA_AUTH_ACCESS_MINUTES` / `TAIGA_AUTH_REFRESH_HOURS` | `15` / `12` | JWT lifetimes (open question concept §10.3) |
| `TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS` | `90` | |
| `TAIGA_AUTH_TOTP_ISSUER` | (empty) | name in authenticator apps; default `Taiga (<TAIGA_SITES_DOMAIN>)`, so several instances can be told apart |
| `TAIGA_AUTH_LAB`, `AUTHLIB_INSECURE_TRANSPORT` | **do not set** | lab only (http issuers) |
| IdP client secrets | **Secret**, e.g. `TINE_A_RP_SECRET` | read only by `authcore_seed` (`client_secret_env`), stored encrypted in the DB |
| `SESSION_COOKIE_SECURE`, `CSRF_COOKIE_SECURE` | `True` (default) | the lab sets `False` (http) |

```yaml
# excerpt deployment taiga-back (taiga-async the same)
env:
  - {name: TAIGA_AUTH_ENABLED, value: "True"}
  - {name: TAIGA_AUTH_PLUGINS, value: "mfa,oidcmulti,agenttokens"}
  - {name: TAIGA_AUTH_TRUSTED_PROXIES, value: "10.42.0.0/16"}
  - {name: TAIGA_AUTH_BREAKGLASS_NETWORKS, value: "10.10.0.0/24"}
  - name: TAIGA_AUTH_ENC_KEY
    valueFrom: {secretKeyRef: {name: taiga-auth, key: enc-key}}
  - name: TINE_A_RP_SECRET
    valueFrom: {secretKeyRef: {name: taiga-auth, key: tine-a-rp-secret}}
# deployment taiga-front: the same two switches
env:
  - {name: TAIGA_AUTH_ENABLED, value: "True"}
  - {name: TAIGA_AUTH_PLUGINS, value: "mfa,oidcmulti,agenttokens"}
```

Ingress/gateway: all plugin endpoints are under `/api/v1/…`. No extra route is needed. The ingress must set `X-Forwarded-For` (overwrite, not append from the client).

Readiness: the image runs `migrate` in the entrypoint. In addition, the deploy job should run `python manage.py check --tag security`. It fails on `authcore.E001` (new token path in Taiga) and E002–E006 (missing settings).

## 3. Registering an IdP (Tine)

1. Tine: install the SSO app, `conf.d/sso.inc.php` (`oauth2.enabled=true`), MFA via `conf.d/mfa.inc.php` with `areaLocks` for `Tinebase_login` (`policy: required`; in production TOTP/passkey, **not** PIN alone). **Do not** set `TINE20_LOGIN_USERNAME/PASSWORD` in production (the Tine login page pre-fills them).
2. Relying party in Tine (admin UI or JSON-RPC `SSO.saveRelyingParty`, see `deploy/lab/bootstrap/tine_bootstrap.py`): `name` = **client_id** (e.g. `taiga`), `config_class=SSO_Model_OAuthOIdRPConfig`, `redirect_urls=["https://<taiga>/api/v1/auth-ext/oidc/<slug>/callback"]`, `is_confidential=true`, secret. Token endpoint: `client_secret_basic` only.
3. Taiga: `python manage.py authcore_seed idps.json` (format see `deploy/lab/taiga/seed.json`; secrets only via `client_secret_env`), or Django admin → *Identity providers*.
   - IdP without `amr`/`email_verified` claims: `mfa_policy=trust_contract`, `email_trusted=True` (both shown in red in the admin). IdP with `amr`: `require_claim` with `mfa_amr_any=["otp","hwk","sms","mfa"]`, `email_trusted=False`.
   - `allow_auto_provision` only for the internal IdP. Partners only via invitation.
   - `username_prefix` (e.g. `partner-`): usernames of new accounts are `<prefix><preferred_username>` (fallback: local part of the email). With several IdPs at most one without prefix (`authcore.W012`). Existing accounts keep their username.
   - **Saving an IdP assigns the existing accounts of its email domains** (enabled IdP, oidcmulti installed): `local_mfa` accounts and accounts without policy → `idp` (pre-assigned, linked at the first SSO login). Not touched: `breakglass`, `service`, accounts of another IdP. Check beforehand with `manage.py authcore_assign_idp --idp <slug>` (dry-run).

### Login policy per account

| Mode | Login |
|---|---|
| `idp` | via the assigned IdP. **`allow_local`** (default off): additionally password + TOTP. The login mask still sends the user to the IdP; the local login is offered via the small "Sign in with password" link (shown for every address, the backend decides). Switching it off ends the local sessions. |
| `local_mfa` | password + TOTP (accounts without an IdP, e.g. external email addresses) |
| `breakglass` | password + TOTP, only from `TAIGA_AUTH_BREAKGLASS_NETWORKS` |
| `service` | no interactive login, only access tokens (agent accounts) |

Django admin → *User auth policies*, or `authcore_seed` (`{"username": …, "mode": "idp", "idp": "tine-a", "allow_local": true}`).

## 4. Rollout (one-time)

0. Back up the DB. Announce a maintenance window (everyone is logged out).
1. Deploy the new images (back, async, front). The plugin migrations run automatically.
2. Create IdPs: `manage.py authcore_seed idps.json`.
3. Assign policies. **Required:** users without a policy cannot sign in (audit `login_denied`, reason `no_policy`; the login mask only says "Sign-in failed"). `manage.py check --tag security` warns with `authcore.W011` as long as active users have no policy (the chart's migrate job prints it).
   ```sh
   manage.py authcore_rollout --dry-run
   manage.py authcore_rollout --breakglass admin1 admin2   # IdP domain -> idp, others -> local_mfa
   manage.py authcore_assign_idp --idp tine-a               # check: who would be assigned (dry-run)
   ```
   Pre-assigned accounts are linked at the first SSO login (verified email + IdP domain) and keep their username. This is the **only** case in which an existing account is linked via the email. Accounts that should also keep the password login: set `allow_local` afterwards.
4. **Old tokens:** become invalid immediately. Every JWT must carry the claims `tam`/`tep`, which old tokens do not have. In addition, `authcore_rollout` denylists all `OutstandingToken`s (incomplete on its own, since Taiga does not record rotated refresh tokens). Built-in app tokens (`Authorization: Application …`) are switched off.
5. Breakglass admins set up TOTP at their first login (from the breakglass network). After that the Django admin (`/admin/`) also only works with TOTP.
6. Create twins for agent users: Django admin → *Agent twins* → add (owner), then add the twin to the projects by **email address** (`<user>+agent@<domain>`) with the role "Agent" (Taiga only accepts usernames of "contacts"). Alternative: `manage.py agenttokens_create_twin <owner> --project <slug>`.
7. CronJob (hourly): `manage.py authcore_cleanup` (OIDC states, old failed-attempt counters, expired refresh tokens).

## 5. Running it

- **Audit log:** every event goes to the DB (`AuthEvent`, Django admin, read-only, export as JSON lines) **and** as a JSON line on stdout (logger `taiga_auth.audit`, field `"source": "taiga-auth"`) for the cluster logging. Export: `manage.py authcore_audit_export --hours 24`. Suggested alerts: many `mfa_locked`/`login_failed` from one IP, `oidc_failed` with `reason=idp_error` (IdP/keys), `login_blocked` (someone tries `type=normal`).
- **Admin actions:** *User auth policies* → "Invalidate all tokens" (immediate, epoch +1). *TOTP devices* → "Reset MFA". *MFA throttles* → "Unlock". *Access tokens* → "Revoke". Policy changes always invalidate the user's tokens. Deactivating a user invalidates them immediately (signal).
- **Key rotation `TAIGA_AUTH_ENC_KEY`:** `"<new>,<old>"` → deploy → `manage.py authcore_rotate_keys` → `"<new>"` → deploy.
- **IdP key rotation:** automatic (JWKS cache 1 h, unknown `kid` → reload, at most every 60 s).
- **Deactivating a user at the IdP:** a new login fails immediately. An existing Taiga session runs at most until the refresh expires (12 h, Phase 1). Immediate: "Invalidate all tokens" in Taiga (OFFENE_FRAGEN #3).

## 6. Rollback

1. `TAIGA_AUTH_ENABLED=False` on back/async **and** front (the front image then renders Taiga's own login: `defaultLoginEnabled=true`, no plugins; alternatively deploy the upstream front image). Tested in the lab: `type=normal` works again right away.
2. Consequences: MFA is off. Accounts created via OIDC have **no password** (they can set one via "Forgot password"). The plugin tables remain (no data loss).
3. Re-enabling: tokens from the rollback period are immediately invalid again (missing claims). Policies, TOTP and identities still exist.

## 7. Upgrading Taiga

1. Build the base at the new commit: `UPSTREAM_BACK_REF=<commit> make images`.
2. `make lab-up lab-seed lab-test` (unit + E2E). Pay particular attention to:
   - `authcore.E001` (new way to issue tokens → check whether the middleware covers it, then add it to `TOKEN_ISSUE_ALLOWLIST`),
   - E2E #3/#2 (the front plugin depends on the slot structure of the invitation page),
   - `make lab-test-matrix` (every plugin combination),
   - the `auth`/`register`/`refresh` endpoints in `taiga/auth/api.py` (middleware rules by path).
3. Keep an eye on `docs/UPSTREAM.md`: once the core hooks are upstream, parts of the middleware can go away.

## 8. Lab

`make images lab-up lab-seed lab-test lab-down` (see the Makefile). Needs about 2.5 GB RAM in steady state, every service has a memory limit (the Tine install peaks at > 640 MB). The host must not pass `nofile` = 2^30 to RabbitMQ unlimited (the compose file sets `ulimits`).
