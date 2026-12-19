# Single sign-on with several identity providers

Plugin `oidcmulti` (backend `taiga_contrib_oidcmulti`, front `taiga-auth-oidc`).

| Email first | Login at the IdP | Back in Taiga |
|---|---|---|
| ![Email step](screenshots/01-login-email.png) | ![IdP login](screenshots/02-sso-idp-login.png) | ![Signed in](screenshots/03-sso-signed-in.png) |

## How it works

1. The login asks for the email address. Its domain decides (home-realm discovery): an IdP domain → redirect to that IdP, otherwise password + TOTP ([local accounts](mfa.md)). The answer is the same for unknown and local addresses, so the step does not reveal which accounts exist.
2. OpenID Connect authorization code flow with PKCE (S256), `state`, `nonce` and a browser-bound HttpOnly cookie (protection against login CSRF and code injection).
3. The ID token is validated: signature via the IdP's JWKS (cache 1 h, key rotation), exact `iss`, `aud`/`azp`, `exp`/`iat` (≤ 60 s leeway), `nonce`, and the MFA rule of the IdP. `email`/`name` come from userinfo if the ID token does not carry them (with a `sub` check).
4. Back in Taiga the front exchanges a single-use code (60 s) for Taiga's tokens. No Taiga tokens appear in URLs.

## Accounts

- **Assignment only via `(IdP, sub)`**, never via the username or a later email change.
- **First link via the email** only if it is verified (`email_verified=true`, or `email_trusted` at the IdP) and its domain belongs to the IdP, and only
  - for an account pre-assigned to this IdP (see below), or
  - when accepting a project invitation, or
  - for new accounts if the IdP has `allow_auto_provision`.
- An existing account is **never taken over** by an email match otherwise.
- **Usernames:** existing accounts keep theirs (mentions and profile links in Taiga are stored as text). New accounts get `<username_prefix><preferred_username>` (fallback: local part of the email, a 4-hex suffix on collision). The prefix is set per IdP, e.g. `partner-`; with several IdPs at most one may be without prefix (`authcore.W012`).

### Existing accounts switch to SSO automatically

Saving an IdP (and `authcore_rollout`) assigns the accounts of its email domains to it: accounts with `local_mfa` and accounts without a policy get mode `idp` and are linked at their first SSO login. Not touched: `breakglass`, `service`, accounts of another IdP. Check beforehand:

```sh
manage.py authcore_assign_idp --idp tine           # dry-run: who would be assigned
manage.py authcore_assign_idp --idp tine --apply
```

This trusts the IdP for its domains: whoever controls `x@domain` at the IdP gets the Taiga account `x@domain`.

### Local login for IdP accounts

Per account, `allow_local` (default off) additionally allows password + TOTP. The email step still sends the user to the IdP; the local login is only offered via a small "Sign in with password" link. The link is shown for every address (it does not reveal who may sign in locally); without `allow_local` the password login fails with the same message as a wrong password. Switching `allow_local` off ends the local sessions.

| Password link | IdP settings | Login policy |
|---|---|---|
| ![Password link](screenshots/10-password-link.png) | ![IdP admin](screenshots/12-admin-idp.png) | ![Policy admin](screenshots/13-admin-policy.png) |

## MFA at the IdP

Per IdP, `mfa_policy`:

- `require_claim`: the ID token must prove MFA, via `amr` (any of `mfa_amr_any`, e.g. `["otp","hwk","sms","mfa"]`) or `acr` (e.g. `https://refeds.org/profile/mfa`).
- `trust_contract`: the IdP enforces MFA by contract, the token is not checked (shown in red in the admin).

## Registering an IdP

1. At the IdP (example tine): SSO app with OAuth2 enabled, MFA enforced for the login (TOTP/passkey, not a PIN alone). Relying party: `client_id` = name of the relying party, redirect URL `https://<taiga>/api/v1/auth-ext/oidc/<slug>/callback`, confidential client with secret (`client_secret_basic`).
2. In Taiga: Django admin → *Identity providers*, or `manage.py authcore_seed idps.json` (format: `deploy/lab/taiga/seed.json`; secrets only via `client_secret_env`, i.e. the name of an environment variable).

| Field | Meaning |
|---|---|
| `slug`, `label` | internal name / button text |
| `issuer`, `client_id`, client secret | OIDC client; the issuer must use https |
| `email_domains` | domains for the email step and the automatic assignment |
| `mfa_policy`, `mfa_amr_any`, `mfa_acr_values` | MFA rule (above) |
| `email_trusted` | a *missing* `email_verified` counts as verified (never a sent `false`) |
| `allow_auto_provision` | create accounts at the first login (internal IdP only; partners via invitation) |
| `username_prefix` | prefix for new usernames |

## Invitations

An invitation to an address in an IdP domain is accepted via SSO with that IdP; other addresses register with password + TOTP. The invitation page shows the matching method only.

## Limits

- No back-channel logout: a session ends with its refresh token (12 h) or via "Invalidate all tokens".
- Groups from the IdP (`groups` claim) are not evaluated yet (Taiga has project roles, not groups; [open questions](open-questions.md)).

## Languages

The login and all plugin pages are available in English and German; the language follows the Taiga user profile, before the login the instance default.

![German login](screenshots/11-de-login.png)
