"""Audit log: DB (AuthEvent, visible in the Django admin) + JSON lines on stdout (logger taiga_auth.audit)."""
import json
import logging

from django.utils import timezone

from . import conf
from .netutil import client_ip, user_agent

logger = logging.getLogger("taiga_auth.audit")


def record(event, *, request=None, user=None, success=True, method="", idp="", user_repr="", **data):
    from .models import AuthEvent
    ip = client_ip(request) if request is not None else None
    ev = AuthEvent.objects.create(
        created_at=timezone.now(),
        event=event,
        success=success,
        user=user if (user is not None and getattr(user, "pk", None)) else None,
        user_repr=(user_repr or (getattr(user, "username", "") if user is not None else ""))[:255],
        method=method or "",
        idp_slug=idp or "",
        ip=ip or None,
        user_agent=user_agent(request) if request is not None else "",
        data=data,
    )
    if conf.get("AUDIT_STDOUT"):
        logger.info(json.dumps(as_dict(ev), ensure_ascii=False, sort_keys=True))
    return ev


def as_dict(ev):
    return {
        "ts": ev.created_at.isoformat(), "event": ev.event, "success": ev.success,
        "user_id": ev.user_id, "user": ev.user_repr, "method": ev.method, "idp": ev.idp_slug,
        "ip": ev.ip, "ua": ev.user_agent, "data": ev.data, "source": "taiga-auth",
    }
