# Status

## Milestone 1 – Checking the findings ✔ (15.12.2026)
Result in `docs/BEFUNDE.md`. Key corrections to the concept:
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
  - Tine JSON-RPC: `SSO.searchRelyingPartys` (sic), there is no `searchRelyingParties`. `client_id` = RP `name`. Token endpoint supports only `client_secret_basic`.
  - The Tine login page pre-fills `TINE20_LOGIN_USERNAME/PASSWORD` (variables for the auto-install). Do not set them in production (→ BETRIEB.md).
  - `mcr.microsoft.com` and the Playwright browser CDN are not reachable, so the e2e image uses python-slim + Debian chromium (`executable_path`).

## Milestone 3 – authcore ✔ (15.12.2026)
- Package `core/taiga_contrib_authcore`: models (`UserAuthPolicy`, `IdentityProvider`, `ExternalIdentity`, `AuthEvent`), `AuthPolicyMiddleware`, `PolicyJWTAuthentication`, `issue_tokens()`, audit (DB + JSON lines on stdout), Django admin, `ROOT_URLCONF` wrapper, `settings_append.apply()`, commands `authcore_seed`, `authcore_rollout`, `authcore_audit_export`.
- **Design decision (deviates from the concept):** Taiga does not write rotated refresh tokens to `OutstandingToken`, so "denylist all outstanding tokens" is not enough. Every JWT therefore carries `tam` (login method), `tep` (token epoch per user) and `auth_time`. `PolicyJWTAuthentication` (every request) and the refresh middleware compare them with the current policy. Effect: tokens from before the rollout, after a policy change, after deactivation (signal) or "log out" (admin action) are invalid **immediately**, not only once they expire. Cost: one DB query per request (select_related).
- `IdentityProvider`/`ExternalIdentity` are in the core (otherwise a circular dependency with oidcmulti).
- Middleware deny by default: `POST /api/v1/auth` only with a JSON body and a registered plugin type. Password recovery for non-local accounts answers like an unknown account (no hint). `/admin/` only from `ADMIN_NETWORKS` (default = breakglass networks).
- Regression guard: system check `authcore.E001` (AST scan of taiga-back for `make_auth_response_data`, `RefreshToken/AccessToken(...)`, `.for_user`, `.access_token`) against `TOKEN_ISSUE_ALLOWLIST`. Currently it finds exactly the 5 known sites. Additional checks E002–E006 for settings.
- Tests: `make lab-unit` → 25 passed (incl. #6, #7, #18, refresh/epoch, breakglass network, recovery, token-path scanner with a synthetic new site). Lab smoke test against `taiga.test`: #6/#7/#18 OK.
