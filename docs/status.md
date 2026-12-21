# Status

## Milestone 1 – Checking the findings ✔ (15.12.2026)
Key corrections to the concept:
- The settings key is `SIMPLE_JWT`. `refresh` checks neither user nor policy itself, so the middleware has to.
- No auth-plugin slot in `invitation-register-form`, so the plugin must hide it itself.
- Rollout: denylist all refresh tokens instead of emptying the table.
- Resource note: the lab host has 2 CPUs / 4 GB RAM. The full lab (Taiga + 2× Tine + Playwright) is tight.

## Milestone 2 – Lab without plugins ✔ (15.12.2026)
- `deploy/lab/docker-compose.yml`: Taiga (taiga-back built from `ac6755f`, because `taigaio/taiga-back:latest` is from 07/2026 and lacks the invitation-token fix from 10/2026), Tine A/B (`tinegroupware/tine:2026`, MariaDB 11.8, Valkey 9), mock-oauth2-server, Mailpit, e2e.
- `make lab-up` starts in stages, `deploy/lab/bootstrap/tine.sh` is idempotent: admin PIN (PHP via Tine controllers, because MFA is `required` and JSON-RPC is only possible afterwards), users + PIN and RP via JSON-RPC.
- Verified with `deploy/lab/e2e/tools/probe_tine_oidc.py`: authorize → Tine login → PIN dialog → code → token. PKCE S256 is enforced (wrong verifier/replay → `invalid_grant`).
- Findings:
  - Crash cause: host `nofile`=2^30 → Erlang/RabbitMQ allocated GBs. Fix: `ulimits.nofile` + `mem_limit` for every service.
  - Tine install needs >640 MB peak (limit 1.5 GB). Steady state is about 160 MB.
  - Tine JSON-RPC: `SSO.searchRelyingPartys` (sic), there is no `searchRelyingParties`. `client_id` = RP `name`. Token endpoint: `client_secret_basic` (no `client_secret_post`; `private_key_jwt` advertised, untested).
  - The Tine login page pre-fills `TINE20_LOGIN_USERNAME/PASSWORD` (variables for the auto-install). Do not set them in production (→ operations.md).
  - `mcr.microsoft.com` and the Playwright browser CDN are not reachable, so the e2e image uses python-slim + Debian chromium (`executable_path`).

## Milestone 3 – authcore ✔ (15.12.2026)
- Package `core/taiga_contrib_authcore`: models (`UserAuthPolicy`, `IdentityProvider`, `ExternalIdentity`, `AuthEvent`), `AuthPolicyMiddleware`, `PolicyJWTAuthentication`, `issue_tokens()`, audit (DB + JSON lines on stdout), Django admin, `ROOT_URLCONF` wrapper, `settings_append.apply()`, commands `authcore_seed`, `authcore_rollout`, `authcore_audit_export`.
- **Design decision (deviates from the concept):** Taiga does not write rotated refresh tokens to `OutstandingToken`, so "denylist all outstanding tokens" is not enough. Every JWT therefore carries `tam` (login method), `tep` (token epoch per user) and `auth_time`. `PolicyJWTAuthentication` (every request) and the refresh middleware compare them with the current policy. Effect: tokens from before the rollout, after a policy change, after deactivation (signal) or "log out" (admin action) are invalid **immediately**, not only once they expire. Cost: one DB query per request (select_related).
- `IdentityProvider`/`ExternalIdentity` are in the core (otherwise a circular dependency with oidcmulti).
- Middleware deny by default: `POST /api/v1/auth` only with a JSON body and a registered plugin type. Password recovery for non-local accounts answers like an unknown account (no hint). `/admin/` only from `ADMIN_NETWORKS` (default = breakglass networks).
- Regression guard: system check `authcore.E001` (AST scan of taiga-back for `make_auth_response_data`, `RefreshToken/AccessToken(...)`, `.for_user`, `.access_token`) against `TOKEN_ISSUE_ALLOWLIST`. Currently it finds exactly the 5 known sites. Additional checks E002–E006 for settings.
- Tests: `make lab-unit` → 25 passed (incl. #6, #7, #18, refresh/epoch, breakglass network, recovery, token-path scanner with a synthetic new site). Lab smoke test against `taiga.test`: #6/#7/#18 OK.

## Milestone 4 – mfa ✔ (15.12.2026)
- Package `mfa/taiga_contrib_mfa`: login type `local_mfa` (two steps; step 1 only returns `mfa_ticket` + `next`), `TotpDevice` (secret Fernet-encrypted, `last_used_step` replay protection, ±1 step), `RecoveryCode` (10, Django hasher, single use), `MfaThrottle` (in the DB because Taiga's cache is not shared between workers; 5 failures/user, 20/IP within 15 min, lock 5 min doubling up to 24 h), MFA ticket (signed, 5 min, bound to user + IP + password hash).
- Endpoints `/api/v1/auth-ext/mfa/`: `enroll`, `enroll/confirm`, `register` (invitation without IdP: email is fixed to the invited address, IdP domains refused), `me`, `me/device`, `me/device/confirm`, `me/recovery-codes` (all with the current code).
- Django admin login (`/admin/`) only with TOTP (form + template override in `ready()`), plus admin actions "Reset MFA" and "Unlock". Commands `mfa_reset`, `mfa_lab_enroll` (lab only).
- **Deviation:** `enroll/confirm` issues the JWT directly (password + new TOTP are proven). Otherwise the user would have to wait for the next 30-s code (replay protection).
- authcore: endpoint `core/invitation/<token>` → acceptance method (idp/local) without revealing the address.
- Frontend `front/taiga-auth` (ES2015 Angular-1 module, no build toolchain, QR via vendored `qrcode-generator` 2.0.4 with checked integrity): pack manifest with **one** login plugin (email → IdP or password → TOTP/enrollment/recovery codes, invitation registration) and the userSettings pages "Security" and "Access tokens". Deviation from the concept (one front package per plugin): the login flow has to combine discovery, OIDC and local MFA in one place.
  - Pitfall: the plugin slot on the invitation page sits *inside* Taiga's `<form>`. The directive moves itself out and only then compiles its template (otherwise the HTML parser drops the nested `<form ng-if>`).
- Front image: `defaultLoginEnabled=false`, `publicRegisterEnabled=false`, only our plugin.
- Lab: `SESSION/CSRF_COOKIE_SECURE=False` (http only), Taiga bootstrap `deploy/lab/bootstrap/taiga.sh` (breakglass admin + lab TOTP, IdPs, project "Lab", role "Agent").
- Tests: `make lab-unit` 42 passed. E2E (Playwright/Chromium in the lab network): #3, #4, #5, #6, #7, #18 + Security page → 7 passed, stable in two runs in a row.

## Milestone 5 – oidcmulti ✔ (15.12.2026)
- Package `oidc/taiga_contrib_oidcmulti` (authlib 1.9.11 for the code flow with PKCE S256; ID token validation with `joserfc`, because `authlib.jose` is deprecated): `discover`, `{slug}/start`, `{slug}/callback`, login type `oidc` (single-use code, 60 s, bound to the state **and** to an HttpOnly browser cookie → protection against login CSRF/code injection). No Taiga tokens in URLs. The code lives in the hash fragment and is single use.
- Validation: signature via JWKS (cache 1 h, reload on unknown `kid` at most every 60 s = key rotation), exact `iss`, `aud`/`azp`, `exp`/`iat` with ≤ 60 s leeway, `nonce`, MFA (`amr`/`acr` with `require_claim`). Userinfo as a fallback for `email`/`name` (Tine) with a `sub` check.
- Account assignment only via `(idp, sub)`. First link only with a verified email (or `email_trusted`) **and** a matching domain, via invitation or `allow_auto_provision`. Existing accounts are **never** taken over by email (exception: admin pre-assignment mode=idp for this IdP without an identity).
- Frontend: email → discover → redirect, return via `#oidc_code`. Pitfalls in Taiga's routing: a hash-only change via `$location` reloads the page (aborts the exchange) → hash only cleared together with the path change. Taiga's `tg-login` reacts to every submit in the container → `stopPropagation`. Errors are also shown inline.
- E2E infrastructure: browser blocks everything outside `*.test` (the mock IdP otherwise loads CDN assets), per run a fresh partner user in Tine B via JSON-RPC, old invitation mails are deleted.
- Tests: `make lab-unit` 74 passed (incl. #8–#11, #2 at unit level, key rotation, invalid tokens, takeover attempts). E2E #1, #2, #8, #9, #10, #11, #17 + everything before: **14 passed**, stable in two runs.
- #17 is documented as Phase-1 behavior.

## Milestone 6 – agenttokens ✔ (15.12.2026)
- Package `tokens/taiga_contrib_agenttokens`: `AccessToken` (format `tgat_<prefix8>_<secret 256 bit>`, only SHA-256 stored, constant-time comparison, expiry mandatory ≤ 90 days, scopes `read`/`write`, optional `allowed_paths` (only narrow the allowlist) and `allowed_project_ids` (best effort)), `AgentTwin`.
- `AgentTokenAuthentication` before `PolicyJWTAuthentication`: only reacts to `Bearer tgat_…`. Scope (`read` = GET/HEAD/OPTIONS), path allowlist (stories, tasks, history/comments, attachments, projects/statuses read-only) and blocklist (`/users`, `/memberships`, `/roles`, `/auth*`, token management, webhooks, importer/exporter, …) are enforced in `authenticate()`. Token owner only with a policy of `service`/`idp`/`local_mfa`. `last_used_*` at most once per minute, audit `token_used` at most once per hour per token.
- Endpoints `/api/v1/auth-ext/tokens/` (JWT only): list, create (fresh proof: `idp` → `auth_time` ≤ 10 min, otherwise `reauth_required` + button "sign in again" with `prompt=login&max_age=0`; `local_mfa` → current TOTP; breakglass/service → no), revoke. Plaintext only once.
- Twins: Django admin "Agent twin → add" (owner) creates "First Last (Agent)" with mode=service and an unusable password. Membership through Taiga's normal member management (role "Agent", **by email address** of the twin – Taiga only accepts usernames for "contacts"). Command `agenttokens_create_twin`.
- Frontend: userSettings "Access tokens".
- Tests: `make lab-unit` **90 passed**. E2E #12, #13 (history shows "Alice Intern (Agent)"), #14 (revoked via UI → 401; expiry in the unit test), #15 (breakglass; idp-stale and TOTP in the unit test), #16 → full suite **20 passed**, stable in two runs.

## Milestone 8 – Operations docs ✔ (15.12.2026)
- `docs/operations.md`: images, environment/secrets, IdP registration, rollout (incl. `authcore_assign_idp` for pre-assigning internal users), running it (audit, admin actions, key rotation), rollback (tested in the lab), Taiga upgrades.
- Upstream proposals (kept outside the repo): small core PR (allowed login types, `pre_token_issue`/claims hook, refresh hook), findings B1–B8 (incl. refresh without user check, rotated refresh tokens not in `OutstandingToken`, ineffective `ATOMIC_REQUESTS`, plugin slot inside the form). Nothing submitted.
- New commands: `authcore_assign_idp`, `authcore_rotate_keys`, `authcore_cleanup` (+ tests, 93 unit tests).

## Modular plugins ✔ (16.12.2026)
Requested by Nelius: the login mask comes with authcore, and the other plugins hook into it, so each plugin can be used on its own.
- **Backend:** `taiga_contrib_authcore.registry` (resolvers). `core/discover`, `core/invitation/<token>` and `core/methods` are in authcore. `oidc/discover` is gone: `oidcmulti` registers `idp`, `mfa` registers `password` (fallback, no enumeration). Without a method plugin: `{"method": "none"}` + system check `authcore.W010`. Without `mfa`: the Django admin login is refused, and creating tokens for local accounts gives 403.
- **Frontend:** four packs `taiga-auth` (mask + registry `window.taigaAuth`, plugin queue `window.taigaAuthPlugins`, load order irrelevant), `taiga-auth-mfa`, `taiga-auth-oidc` (also capability `reauth`), `taiga-auth-tokens`. The front image picks the packs at start from `TAIGA_AUTH_PLUGINS`/`TAIGA_AUTH_ENABLED`.
- **Tests:** `test_registry.py`, `test_plugin_matrix.py` (unit, runs for all 8 subsets in `make lab-unit`), `test_09_plugin_matrix.py` (E2E, `make lab-test-matrix`, 6 combinations including core only).
- **Verified in the lab (16.12.2026):** `make lab-test` → 108 unit tests + plugin matrix (8 subsets, authcore tests) + 20 E2E tests green. `make lab-test-matrix` → all 6 combinations green. Rollback with `TAIGA_AUTH_ENABLED=False` on back **and** front: Taiga's own login mask, UI login works (`e2e/tools/rollback_probe.py`).
- Side fix: the E2E helper `ensure_twin` was not idempotent (it created duplicate twins on repeated runs). The twin admin list now shows the username, and `token_targets` is ordered by id.

## Test system, i18n, SSO details ✔ (18./19.12.2026)
- **Deployment:** GitHub Actions builds `ghcr.io/ecclesias-de/taiga-auth-{back,front}`; taiga-chart branch `taiga-auth` (values block `taigaAuth`, migrate hook with its own ConfigMap/Secret). First deployment on the test system: MFA + access tokens without SSO.
- **From the test deployment:** system check `authcore.W011` (users without policy → run `authcore_rollout`); TOTP issuer names the instance.
- **i18n:** German UI (front registry `R.t`/`taT`, formal "Sie" like Taiga) and backend messages (`.po/.mo` via `deploy/tools/i18n.py`), checks in CI.
- **SSO details (requirements 19.12.2026):** `UserAuthPolicy.allow_local` (IdP accounts, default off, small "Sign in with password" link), existing accounts in IdP domains assigned automatically (IdP save, rollout), `IdentityProvider.username_prefix` + `preferred_username` for new accounts (`authcore.W012`), usernames of existing accounts unchanged, groups → phase 2. Fix: pre-assigned accounts are now also linked without `allow_auto_provision`.
- **Verified in the lab (19.12.2026):** 125 unit tests + plugin matrix + 20 E2E tests green; screenshots `docs/screenshots/` via `deploy/lab/bootstrap/screenshots.sh`.

## Agents ✔ (19.12.2026)
- Agents as accounts per person (`AgentTwin` with name, gateway identifier, mail setting), created by the person on the tokens page; agent role per project (`ProjectAgentSettings`), automatic memberships, subset rule (suspended), exclusions by project admins (`TwinProjectState`), avatar with robot badge, name follows the person.
- Tokens belong to the person and act as the person and/or one agent (`X-Taiga-Actor`); agent requests only from `TAIGA_AUTH_AGENT_NETWORKS`, human token requests optionally from `TAIGA_AUTH_TOKEN_NETWORKS`.
- Mode B: exchanged IdP access tokens with `act` (`ExchangedTokenAuthentication`), agent via `act.sub` (auto-created).
- History marker `user.taiga_auth` (actor, via, session, model), audit `agent_request`.
- Project admin page "Agents" (front admin plugin), German translations, docs rewritten in English (`docs/agents.md` etc.).
- Migration in three steps (PostgreSQL refuses ALTER TABLE after row updates in one transaction); tokens of existing twins move to their owners.

## Handover 21.12.2026 ✔
- Default actor of tokens with an agent is always the agent (migration 0005), help text on the tokens page, docs (kind of agent, operating rules, facts for MCP servers), lab script `agent-token.sh` and `docs/integration-testing.md`.
- Tests: 151 unit tests + plugin matrix, E2E 21 passed.

## Reproducibility ✔ (15.12.2026)
From scratch on the lab host: `make lab-down && make images && make lab-up && make lab-seed && make lab-test` → exit 0, **93 unit tests + 20 E2E tests passed** (about 25 min, mostly the Tine install).

## Coverage of the acceptance tests (§7)
| # | E2E | Unit | Note |
|---|---|---|---|
| 1 | ✔ | – | Alice via Tine A + PIN |
| 2 | ✔ | ✔ | fresh partner user in Tine B per run |
| 3 | ✔ | ✔ | |
| 4 | ✔ | ✔ | audit checked via the Django admin (MFA login) |
| 5 | ✔ | ✔ | |
| 6 | ✔ | ✔ | |
| 7 | ✔ | ✔ | |
| 8 | ✔ | ✔ | mock IdP |
| 9 | ✔ | ✔ | |
| 10 | ✔ | ✔ | |
| 11 | ✔ | ✔ | callback and code replay |
| 12 | ✔ | ✔ | |
| 13 | ✔ | ✔ | history: "Alice Intern (Agent)" |
| 14 | ✔ (revoked) | ✔ (expired + revoked) | |
| 15 | ✔ (breakglass) | ✔ (idp stale, TOTP) | the IdP case needs artificially aged `auth_time` → unit |
| 16 | ✔ | ✔ | |
| 17 | ✔ | (core: deactivation → epoch) | Phase 1 documented |
| 18 | ✔ | ✔ | |

## Still open
- Open decisions, in particular the first-time TOTP setup of existing local accounts.
- Groups → project roles (phase 2).
- Pushes to GitHub only after approval.
