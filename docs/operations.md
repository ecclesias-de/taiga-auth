# Operations

Deployment, configuration, rollout, running and rollback of taiga-auth. Applies to taiga-back `ac6755f` (6.10.2-47) and `taigaio/taiga-front:6.10.3` (`deploy/versions.env`).

Feature articles: [SSO](sso.md) · [local accounts with TOTP](mfa.md) · [access tokens](tokens.md) · [agents](agents.md)

## 1. Components

| Image | Build | Contents |
|---|---|---|
| `ghcr.io/ecclesias-de/taiga-auth-back` (taiga-back and taiga-async) | `deploy/build-images.sh` → `deploy/taiga-back/Dockerfile` (target `runtime`) | `taigaio/taiga-back` **built from a pinned commit** (the published `latest` image lacks the invitation-token fix from 10/2026) plus the packages `taiga-contrib-authcore`, `-mfa`, `-oidcmulti`, `-agenttokens` (dependencies `pyotp==2.9.0`, `authlib==1.9.11` → `joserfc`). `config.append.py` is appended to `settings/config.py`. |
| `ghcr.io/ecclesias-de/taiga-auth-front` | `front/build.sh` | `taigaio/taiga-front` plus `/plugins/taiga-auth{,-mfa,-oidc,-tokens}/` (no build toolchain, no CDN). `conf.json.template`: `defaultLoginEnabled=false`, `loginFormType=local_mfa`, `publicRegisterEnabled=false`. `contribPlugins` is set at container start from `TAIGA_AUTH_PLUGINS`/`TAIGA_AUTH_ENABLED`. |

Tags: `X.Y.Z` (from git tags `vX.Y.Z`, never overwritten) and `main` (moving: the latest commit on main). Deployments pin `X.Y.Z`; `main` is for labs and test clusters. Releasing: [§9](#9-releasing).

**Plugin model.** `authcore` (back) and `taiga-auth` (front) are always on. They own the login entry points (`/api/v1/auth-ext/core/…`) and the login mask; the method plugins hook in (`oidcmulti` → method `idp`, `mfa` → method `password`). Any subset of `mfa`, `oidcmulti`, `agenttokens` works; CI tests all of them.

## 2. Configuration

Environment of taiga-back **and** taiga-async (and the migrate job). The front only needs `TAIGA_AUTH_ENABLED` and `TAIGA_AUTH_PLUGINS`.

| Variable | Default | Meaning |
|---|---|---|
| `TAIGA_AUTH_ENABLED` | `True` | `False` = Taiga unchanged (rollback, §6) |
| `TAIGA_AUTH_PLUGINS` | `mfa,oidcmulti,agenttokens` | any subset, **same value on the front**. Without `mfa`: no local logins and no Django admin. Without `mfa` and `oidcmulti`: nobody can sign in (`authcore.W010`) |
| `TAIGA_AUTH_ENC_KEY` | – (**secret**, required) | Fernet key(s), comma separated, first = current: `python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"` |
| `TAIGA_AUTH_TRUSTED_PROXIES` | – | networks of the ingress/gateway pods; only from there `X-Forwarded-For` is evaluated (client IP for lockout, networks, audit). Whoever can reach these proxies directly can choose the client IP: restrict that (chart: `networkPolicy`). |
| `TAIGA_AUTH_BREAKGLASS_NETWORKS` | – | breakglass logins only from here |
| `TAIGA_AUTH_ADMIN_NETWORKS` | breakglass networks | `/admin/` only from here (404 otherwise) |
| `TAIGA_AUTH_ACCESS_MINUTES` / `TAIGA_AUTH_REFRESH_HOURS` | `15` / `12` | JWT lifetimes |
| `TAIGA_AUTH_TOTP_ISSUER` | `Taiga (<TAIGA_SITES_DOMAIN>)` | name in authenticator apps |
| `TAIGA_AUTH_TOKEN_MAX_DAYS` | `90` | maximum validity of access tokens ([tokens](tokens.md)) |
| `TAIGA_AUTH_TOKEN_NETWORKS` | – (everywhere) | requests with access tokens acting as the human only from these networks |
| `TAIGA_AUTH_AGENTS` | `False` | agents on/off ([agents](agents.md)); after switching run `manage.py agenttokens_sync` |
| `TAIGA_AUTH_AGENT_NETWORKS` | – | **required with agents:** agent requests only from these networks (the agent gateway; `agenttokens.E001`) |
| `TAIGA_AUTH_AGENT_TOKEN_MAX_DAYS` | `30` | maximum validity of access tokens that may act as an agent |
| `TAIGA_AUTH_AGENT_STATIC_TOKENS` | `True` | mode A: access tokens may act as agents. `False` = agents only with exchanged IdP tokens |
| `TAIGA_AUTH_AGENT_MAX_TWINS` | `5` | agents per person |
| `TAIGA_AUTH_AGENT_ROLE_NAME` | `Agent` | name of the agent role created in every project |
| `TAIGA_AUTH_AGENT_MAIL` | `off` | default for agent mails: `off`, `owner` (plus address of the person), `custom` |
| `TAIGA_AUTH_AGENT_MAIL_TEMPLATE` | `{local}+agent-{name}@{domain}` | address of an agent (`{local}`/`{domain}` of the person's email, `{name}`, `{username}`) |
| `TAIGA_AUTH_EXCHANGE_IDPS` | – | mode B: IdP slugs whose access tokens (token exchange, `act` claim) are accepted |
| `TAIGA_AUTH_EXCHANGE_AUDIENCE` | – | required `aud` of exchanged tokens, e.g. `https://taiga.example.org` |
| `TAIGA_AUTH_EXCHANGE_SCOPE_READ` / `_WRITE` | `taiga:read` / `taiga:write` | scopes of exchanged tokens |
| `TAIGA_AUTH_EXCHANGE_AUTO_CREATE_TWINS` | `True` | unknown `act.sub` → agent is created automatically |
| `TAIGA_AUTH_LAB`, `AUTHLIB_INSECURE_TRANSPORT` | **do not set** | lab only (http issuers) |
| IdP client secrets, e.g. `TINE_RP_SECRET` | **secret** | referenced by `client_secret_env` when seeding IdPs, stored encrypted |

### taiga-chart

The [taiga-chart](https://github.com/ecclesias-de/taiga-chart) has a `taigaAuth` values block:

```yaml
taigaAuth:
  enabled: true
  plugins: mfa,oidcmulti,agenttokens
  trustedProxies: 10.42.0.0/16          # pod CIDR (the gateway pod passes the X-Forwarded-For of the ingress on)
  breakglassNetworks: 10.10.0.0/24
  tokenMaxDays: 90
  tokenNetworks: ""
  agents:
    enabled: true
    networks: 10.42.0.0/16              # pod CIDR: requests of the MCP server count as the gateway pod (below)
    tokenMaxDays: 30
  exchange:
    idps: ""                            # e.g. tine
    audience: ""                        # e.g. https://taiga.example.org
  extraEnv: []                          # any further TAIGA_AUTH_* variable
  secrets:
    TAIGA_AUTH_ENC_KEY: …               # from sops/existingSecret
    TINE_RP_SECRET: …
backend:
  deployment:
    image: {repository: ghcr.io/ecclesias-de/taiga-auth-back, tag: "1.6.0"}
front:
  deployment:
    image: {repository: ghcr.io/ecclesias-de/taiga-auth-front, tag: "1.6.0"}
```

The migrate job (pre-upgrade hook) runs `manage.py check --tag security` (`checkOnMigrate`) before and after the migrations: it fails on `authcore.E001` (a new token path in Taiga) and the other errors - before the database changes - and prints warnings such as `authcore.W011` (users without login policy) and `agenttokens.W002` (projects without agent role). Rendering fails on invalid networks, a missing `TAIGA_AUTH_ENC_KEY` or `existingSecret` together with `secrets`. Upgrade with `helm upgrade --atomic --wait`. Not on the first install: Helm waits for the pods before the `post-install` migrate job, and the backend becomes ready only after it - install without `--wait`.

Client IP behind the chart's gateway: the backend sees the gateway pod (in `trustedProxies`) and takes the rightmost entry of `X-Forwarded-For` outside `trustedProxies`, or the gateway pod IP if there is none. The gateway passes the `X-Forwarded-For` of its caller on unchanged and adds nothing. So:

- Through the ingress the client IP counts (the ingress must overwrite `X-Forwarded-For`, see below).
- The central MCP server calls the gateway service in the cluster (`http://gateway-<release>/api/v1`, not the public URL) without `X-Forwarded-For`, so its requests count as the gateway pod: `TAIGA_AUTH_AGENT_NETWORKS` must contain the pod network of the gateway pods, not only the address of the MCP server.
- Without network policy any pod in the cluster can call the gateway with any `X-Forwarded-For` and count as coming from the breakglass, admin, token or agent networks. With taiga-auth set `networkPolicy.enabled: true` in the chart: only the pods of the release, the ingress controller and the central MCP server (label `app.kubernetes.io/name: taigactl`) reach backend and gateway.

Details: [docs/taiga-auth.md of the chart](https://github.com/ecclesias-de/taiga-chart/blob/main/docs/taiga-auth.md).

Ingress: all plugin endpoints are below `/api/v1/`. The ingress must overwrite `X-Forwarded-For`.

## 3. Login policy per account

| Mode | Login |
|---|---|
| `idp` | via the assigned IdP. With `allow_local` (default off) also password + TOTP via the small "Sign in with password" link ([SSO](sso.md)) |
| `local_mfa` | password + TOTP ([local accounts](mfa.md)) |
| `breakglass` | password + TOTP, only from `TAIGA_AUTH_BREAKGLASS_NETWORKS` |
| `service` | no interactive login (agent accounts) |

Django admin → *User auth policies*, `authcore_rollout`, or `authcore_seed`. Every policy change invalidates the account's tokens.

## 4. Rollout (one-time)

0. Back up the database, announce a maintenance window (everybody is signed out).
1. Deploy the images (back, async, front). The plugin migrations run automatically.
2. Create the IdPs ([SSO](sso.md#registering-an-idp)).
3. Assign login policies. **Required:** accounts without a policy cannot sign in (`authcore.W011`).
   ```sh
   manage.py authcore_rollout --dry-run
   manage.py authcore_rollout --breakglass admin1 admin2   # IdP domain -> idp, others -> local_mfa
   manage.py authcore_assign_idp --idp tine                 # who would be assigned to the IdP (dry-run)
   ```
4. Old tokens are invalid at once (every JWT needs the claims `tam`/`tep`); `authcore_rollout` also denylists the outstanding refresh tokens. Taiga's application tokens are switched off.
5. Breakglass admins set up TOTP at their first login (from the breakglass network).
6. Agents (optional): `TAIGA_AUTH_AGENTS=True`, `TAIGA_AUTH_AGENT_NETWORKS=<network the agent gateway's requests come from>`, then `manage.py agenttokens_sync` ([agents](agents.md)).
7. CronJob (hourly): `manage.py authcore_cleanup`.

## 5. Running it

- **Audit log:** every event goes to the database (`AuthEvent`, Django admin) **and** as a JSON line to stdout (logger `taiga_auth.audit`, `"source": "taiga-auth"`). Export: `manage.py authcore_audit_export --hours 24`. Alert candidates: many `mfa_locked`/`login_failed` from one IP, `oidc_failed` with `reason=idp_error`, `login_blocked`, `token_denied` with `reason=agent_network`.
- **Admin actions:** *User auth policies* → "Invalidate all tokens". *TOTP devices* → "Reset MFA". *MFA throttles* → "Unlock". *Access tokens* → "Revoke". *Agent twins* → "Deactivate" / "Re-sync memberships". Deactivating a user invalidates the tokens immediately.
- **Key rotation `TAIGA_AUTH_ENC_KEY`:** `"<new>,<old>"` → deploy → `manage.py authcore_rotate_keys` → `"<new>"` → deploy.
- **IdP keys:** rotate automatically (JWKS cache 1 h, unknown `kid` → reload at most every 60 s).
- **User deactivated at the IdP:** a new login fails at once; a running Taiga session ends at the latest with the refresh token (12 h). Immediately: "Invalidate all tokens".

## 6. Rollback

1. `TAIGA_AUTH_ENABLED=False` on back/async **and** front: Taiga's own login is back at once (tested).
2. Consequences: no MFA. Accounts created via SSO have no password (they can use "Forgot password"). The plugin tables remain.
3. Re-enabling: tokens from the rollback period are invalid again; policies, TOTP devices and identities are still there.

## 7. Upgrading Taiga

1. Set the new commit in `deploy/versions.env` and build (`make images`).
2. `make lab-up lab-seed lab-test lab-test-matrix`. Watch out for `authcore.E001` (new way to issue tokens), the invitation page (front plugin slot), and the paths in `taiga/auth/api.py`.

## 8. Lab

`make images lab-up lab-seed lab-test lab-down` (Makefile). About 2.5 GB RAM in steady state; every service has a memory limit.

## 9. Releasing

1. Move the entries under `## Unreleased` in `CHANGELOG.md` to a new section `## X.Y.Z - <date>`.
2. Set `version = "X.Y.Z"` in `core/`, `mfa/`, `oidc/` and `tokens/pyproject.toml`.
3. Commit (`chore(release): X.Y.Z`), tag `vX.Y.Z` on that commit and push both.

CI refuses the tag if it isn't `vX.Y.Z`, doesn't match the pyproject versions, has no CHANGELOG section, or the images `:X.Y.Z` exist already (a version is never overwritten: fix with a new patch release). Versions follow semver; a change that needs action at the update (migration with effect, changed default, new required setting) is at least a minor version and says so in the CHANGELOG.
