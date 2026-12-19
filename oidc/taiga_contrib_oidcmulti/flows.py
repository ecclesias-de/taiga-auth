"""Assigning and creating accounts after a successful OIDC callback.

Rules (concept §3.2):
- The only assignment basis is ExternalIdentity(idp, sub).
- The email is only used for the FIRST link, and only if it is verified
  (email_verified=true, or missing + idp.email_trusted) and the domain belongs to the IdP.
- An existing account is NEVER taken over via the email alone. Exception: an admin has
  explicitly pre-assigned the account to this IdP (policy mode=idp, idp=this IdP) and it does
  not have an identity at this IdP yet.
"""
import re
import secrets

from django.contrib.auth import get_user_model
from django.db import transaction

from taiga.projects.services.invitations import accept_invitation_by_existing_user, get_membership_by_token
from taiga.base import exceptions as exc
from taiga_contrib_authcore.models import ExternalIdentity, UserAuthPolicy
from taiga_contrib_authcore.policy import set_policy

from .provider import OidcError


def verified_email(idp, claims):
    email = (claims.get("email") or "").strip().lower()
    if not email or "@" not in email:
        raise OidcError("email_unverified", "no email")
    ev = claims.get("email_verified")
    if ev is False or (isinstance(ev, str) and ev.lower() == "false"):
        raise OidcError("email_unverified", "email_verified=false")
    if ev is None and not idp.email_trusted:
        raise OidcError("email_unverified", "email_verified missing")
    if not idp.matches_email_domain(email):
        raise OidcError("email_unverified", f"domain not allowed for {idp.slug}")
    return email


def _unique_username(idp, claims, email):
    """Username of a NEW account: <idp.username_prefix><preferred_username>, fallback: the local
    part of the email. Existing accounts keep their username (assignment only via (idp, sub))."""
    raw = claims.get("preferred_username") if isinstance(claims.get("preferred_username"), str) else ""
    raw = raw.split("@")[0] if "@" in raw else raw  # some IdPs send the email as preferred_username
    name = re.sub(r"[^a-zA-Z0-9_.-]", "", raw) or re.sub(r"[^a-zA-Z0-9_.-]", "", email.split("@")[0]) or "user"
    base = (idp.username_prefix + name)[:200]
    User = get_user_model()
    name = base
    while User.objects.filter(username__iexact=name).exists():
        name = f"{base}-{secrets.token_hex(2)}"
    return name


def _full_name(claims, email):
    name = claims.get("name") or " ".join(p for p in (claims.get("given_name"), claims.get("family_name")) if p)
    return (name or email.split("@")[0])[:256]


def _link_or_create(idp, sub, email, claims):
    User = get_user_model()
    existing = User.objects.filter(email__iexact=email).first()
    if existing is not None:
        pol = getattr(existing, "auth_policy", None)
        pre_assigned = (pol is not None and pol.mode == UserAuthPolicy.MODE_IDP and pol.idp_id == idp.pk
                        and not ExternalIdentity.objects.filter(idp=idp, user=existing).exists())
        if not pre_assigned:
            raise OidcError("account_conflict", f"user {existing.pk} exists with this email")
        ExternalIdentity.objects.create(idp=idp, sub=sub, user=existing, email_at_link=email)
        return existing, "linked"
    user = User.objects.create(username=_unique_username(idp, claims, email), email=email, full_name=_full_name(claims, email),
                               verified_email=True, read_new_terms=True, accepted_terms=True)
    user.set_unusable_password()
    user.save(update_fields=["password"])
    set_policy(user, UserAuthPolicy.MODE_IDP, idp)
    ExternalIdentity.objects.create(idp=idp, sub=sub, user=user, email_at_link=email)
    return user, "created"


@transaction.atomic
def resolve_user(idp, claims, invitation_token=""):
    """Returns (user, how). how in {"identity", "linked", "created"}. Raises OidcError."""
    sub = str(claims["sub"])
    ident = ExternalIdentity.objects.select_related("user").filter(idp=idp, sub=sub).first()
    if ident is not None:
        if invitation_token:
            try:
                accept_invitation_by_existing_user(invitation_token, ident.user_id)
            except (exc.NotFound, exc.IntegrityError):
                raise OidcError("invitation_invalid")
        return ident.user, "identity"

    if invitation_token:
        try:
            membership = get_membership_by_token(invitation_token)
        except exc.NotFound:
            raise OidcError("invitation_invalid")
        email = verified_email(idp, claims)
        if email != (membership.email or "").strip().lower():
            raise OidcError("email_unverified", "email differs from invitation")
        user, how = _link_or_create(idp, sub, email, claims)
        accept_invitation_by_existing_user(invitation_token, user.id)
        return user, how

    if idp.allow_auto_provision:
        email = verified_email(idp, claims)
        return _link_or_create(idp, sub, email, claims)

    # without auto-provisioning: only accounts pre-assigned to this IdP are linked (no new accounts)
    email = verified_email(idp, claims)
    existing = get_user_model().objects.filter(email__iexact=email).first()
    if existing is not None:
        return _link_or_create(idp, sub, email, claims)  # links if pre-assigned, else account_conflict
    raise OidcError("no_account")
