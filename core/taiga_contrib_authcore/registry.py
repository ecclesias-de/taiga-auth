"""Login method registry: plugins hook into authcore's login flow.

authcore owns the login entry points (`core/discover`, `core/invitation/<token>`) and the login
mask in the frontend. It knows no login method itself. Every method plugin registers a resolver in
its AppConfig.ready():

    from taiga_contrib_authcore.registry import register_resolver
    register_resolver("idp", resolve_idp, order=100)

A resolver is called as `fn(email, user=..., policy=..., invitation=...)` and returns a dict
`{"method": "<name>", ...}` (public answer for the frontend) or None (not responsible). The
first non-None answer in `order` wins. If nobody answers, the answer is `{"method": "none"}`.

Rules for resolvers (anti-enumeration): the answer must not reveal whether an account exists.
Unknown addresses and local accounts must get the same answer.

- discover: `user`/`policy` are the account with this email (or None).
- invitation: `invitation` is the pending membership. `user`/`policy` are None: the answer only
  depends on the invited address (like before the split).
"""
from dataclasses import dataclass
from typing import Callable

NONE = {"method": "none"}


@dataclass(frozen=True)
class Resolver:
    name: str
    fn: Callable
    order: int


_resolvers: dict = {}


def register_resolver(name, fn, order=100):
    """Registers (or replaces) the resolver `name`."""
    _resolvers[name] = Resolver(name, fn, order)


def unregister_resolver(name):
    _resolvers.pop(name, None)


def methods():
    """Names of the registered login methods, in resolution order."""
    return [r.name for r in sorted(_resolvers.values(), key=lambda r: r.order)]


def resolve(email, *, user=None, policy=None, invitation=None):
    for r in sorted(_resolvers.values(), key=lambda r: r.order):
        answer = r.fn(email, user=user, policy=policy, invitation=invitation)
        if answer is not None:
            return dict(answer)
    return dict(NONE)
