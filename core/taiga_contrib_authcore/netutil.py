import ipaddress

from . import conf


def _nets(values):
    if isinstance(values, str):
        values = [v for v in values.split(",") if v.strip()]
    return [ipaddress.ip_network(v.strip(), strict=False) for v in values or []]


def in_networks(ip, networks) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in n for n in _nets(networks))


def client_ip(request) -> str:
    """Client IP. X-Forwarded-For is only evaluated if REMOTE_ADDR is a trusted proxy;
    then the rightmost untrusted entry is taken."""
    meta = getattr(request, "META", None) or getattr(getattr(request, "_request", None), "META", {})
    remote = meta.get("REMOTE_ADDR", "")
    trusted = conf.get("TRUSTED_PROXIES")
    if not in_networks(remote, trusted):
        return remote
    xff = [p.strip() for p in meta.get("HTTP_X_FORWARDED_FOR", "").split(",") if p.strip()]
    for hop in reversed(xff):
        if not in_networks(hop, trusted):
            return hop
    return xff[0] if xff else remote


def user_agent(request) -> str:
    meta = getattr(request, "META", None) or getattr(getattr(request, "_request", None), "META", {})
    return (meta.get("HTTP_USER_AGENT") or "")[:400]
