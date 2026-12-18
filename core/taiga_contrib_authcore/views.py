"""Core endpoints under /api/v1/auth-ext/core/.

The login entry points live here (not in a method plugin), so every combination of plugins
works. The answers come from the resolvers of the installed plugins (registry.py).
"""
from django.contrib.auth import get_user_model
from django.utils.translation import gettext as _
from django.utils import timezone

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView

from . import registry


class Discover(APIView):
    """{email} -> {"method": "idp", "idp": slug, ...} | {"method": "password"} | {"method": "none"}.
    Unknown and local accounts get the same answer."""
    def post(self, request, *args, **kwargs):
        email = request.DATA.get("email")
        if not isinstance(email, str) or "@" not in email:
            raise exc.WrongArguments(_("email required"))
        email = email.strip().lower()
        user = get_user_model().objects.filter(email__iexact=email).select_related("auth_policy__idp").first()
        policy = getattr(user, "auth_policy", None) if user else None
        return response.Ok(registry.resolve(email, user=user, policy=policy))


class InvitationMethod(APIView):
    """How can this invitation be accepted? Same answer format as Discover. Does not reveal the
    invited address. Only open invitations (like Taiga's InvitationViewSet: pending, not expired)."""
    def get(self, request, token=None, *args, **kwargs):
        from taiga.projects.models import Membership
        m = Membership.objects.filter(token=token, user__isnull=True,
                                      token_expires_at__gt=timezone.now()).first()
        if m is None:
            raise exc.NotFound()
        return response.Ok(registry.resolve((m.email or "").strip().lower(), invitation=m))


class Methods(APIView):
    """Installed login methods (for diagnostics and the frontend). No account data."""
    def get(self, request, *args, **kwargs):
        return response.Ok({"methods": registry.methods()})
