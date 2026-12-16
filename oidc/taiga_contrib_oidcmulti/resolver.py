"""authcore resolver: does this email sign in via an IdP?"""
from taiga_contrib_authcore.models import IdentityProvider, UserAuthPolicy


def _answer(idp):
    return {"method": "idp", "idp": idp.slug, "label": idp.label, "logo_url": idp.logo_url}


def _by_domain(email):
    return next((i for i in IdentityProvider.objects.filter(enabled=True) if i.matches_email_domain(email)), None)


def resolve_idp(email, *, user=None, policy=None, invitation=None):
    if invitation is not None:
        idp = _by_domain(email)
        return _answer(idp) if idp else None
    if policy is not None:
        # an explicit policy wins over the domain (local accounts in an IdP domain stay local)
        if policy.mode == UserAuthPolicy.MODE_IDP and policy.idp.enabled:
            return _answer(policy.idp)
        return None
    idp = _by_domain(email)
    return _answer(idp) if idp else None
