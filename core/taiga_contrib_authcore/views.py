"""Core endpoints under /api/v1/auth-ext/core/."""
from django.utils import timezone

from taiga.base import exceptions as exc
from taiga.base import response
from taiga.base.api.views import APIView

from .models import IdentityProvider


class InvitationMethod(APIView):
    """How can this invitation be accepted? {"method": "idp", "idp": slug, "label": ...} or
    {"method": "local"}. Does not reveal the invited address. Only open invitations
    (like Taiga's InvitationViewSet: pending and not expired)."""
    def get(self, request, token=None, *args, **kwargs):
        from taiga.projects.models import Membership
        m = Membership.objects.filter(token=token, user__isnull=True,
                                      token_expires_at__gt=timezone.now()).first()
        if m is None:
            raise exc.NotFound()
        for idp in IdentityProvider.objects.filter(enabled=True):
            if idp.matches_email_domain(m.email):
                return response.Ok({"method": "idp", "idp": idp.slug, "label": idp.label,
                                    "logo_url": idp.logo_url})
        return response.Ok({"method": "local"})
