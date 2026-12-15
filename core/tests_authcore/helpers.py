import pytest
from django.test import RequestFactory

from tests import factories as f
from taiga_contrib_authcore.models import IdentityProvider, ExternalIdentity
from taiga_contrib_authcore.policy import set_policy


def make_request(ip="127.0.0.1"):
    return RequestFactory().post("/api/v1/auth", REMOTE_ADDR=ip)


def user_with_policy(mode, idp=None, **kw):
    user = f.UserFactory(**kw)
    set_policy(user, mode, idp)
    return user


def make_idp(slug="idp-x", **kw):
    idp = IdentityProvider(slug=slug, label=slug, issuer=f"http://{slug}.test", client_id="taiga",
                           email_domains=kw.pop("email_domains", [f"{slug}.test"]), **kw)
    idp.client_secret = "s3cret"
    idp.save()
    return idp


def link(idp, user, sub="sub-1"):
    return ExternalIdentity.objects.create(idp=idp, user=user, sub=sub)
