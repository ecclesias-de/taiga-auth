# Local accounts with two-factor authentication

Plugin `mfa` (backend `taiga_contrib_mfa`, front `taiga-auth-mfa`). For accounts without an IdP (policy `local_mfa`), breakglass admins, and IdP accounts with `allow_local`.

| Password | TOTP setup at the first login | Recovery codes |
|---|---|---|
| ![Password](screenshots/05-login-password.png) | ![TOTP setup](screenshots/06-totp-setup.png) | ![Recovery codes](screenshots/07-recovery-codes.png) |

| Later logins | Settings: Security |
|---|---|
| ![TOTP code](screenshots/08-login-totp.png) | ![Security settings](screenshots/09-security-settings.png) |

## Login

1. Email → password. The password step only returns a short-lived MFA ticket (5 min, bound to the account, the client IP and the password hash).
2. TOTP code (RFC 6238, ±1 step, each code only once) or a recovery code.
3. Without a TOTP device the setup follows directly: QR code (issuer `Taiga (<domain>)`, so several instances can be told apart; `TAIGA_AUTH_TOTP_ISSUER`), confirmation with a code, 10 recovery codes shown once.

## Protection

- **Lockout:** 5 failures per account or 20 per IP within 15 minutes → locked for 5 minutes, doubling up to 24 hours. Counted in the database (shared between workers).
- TOTP secrets are encrypted (Fernet, `TAIGA_AUTH_ENC_KEY`); recovery codes are hashed.
- Taiga's own login (`type=normal`) and public registration are off; registration only via project invitation (the email address is the invited one, IdP domains are refused).
- Password reset for accounts that are not local answers like for an unknown account.

## Settings → Security

Shows the second factor, allows a new TOTP device (with the current code) and new recovery codes.

## Breakglass and Django admin

- Policy `breakglass`: password + TOTP, only from `TAIGA_AUTH_BREAKGLASS_NETWORKS`.
- `/admin/` only from `TAIGA_AUTH_ADMIN_NETWORKS` and only with TOTP (the admin login form gets a code field). Without the mfa plugin the Django admin refuses every login.
- Admin actions: "Reset MFA" (TOTP devices), "Unlock" (MFA throttles); command `mfa_reset <username>`.

## Migration of existing accounts

Existing local accounts set up TOTP at their next login. Until then the account is only as safe as its password ([open questions](open-questions.md)).
