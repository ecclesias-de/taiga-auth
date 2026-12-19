"""Per-request state (contextvars, reset by AgentContextMiddleware at the start of each request).

actor:   who acts with a token in this request, set by the token authentication classes:
         {"user_id", "actor": "human"|"agent", "owner": username, "twin": name|None,
          "via": "agent:<name>"|None, "session": str|None, "model": str|None, "token": str}
request: the current Django request (for signal handlers, e.g. moveTo on role deletion)
syncing: True while agents.py changes memberships itself (signal handlers ignore those changes)
"""
import contextlib
import contextvars

_actor = contextvars.ContextVar("taiga_auth_actor", default=None)
_request = contextvars.ContextVar("taiga_auth_request", default=None)
_syncing = contextvars.ContextVar("taiga_auth_syncing", default=False)
_deleting = contextvars.ContextVar("taiga_auth_deleting", default=frozenset())


def reset(request=None):
    _actor.set(None)
    _request.set(request)
    _syncing.set(False)
    _deleting.set(frozenset())


def set_actor(info):
    _actor.set(info)


def get_actor():
    return _actor.get()


def get_request():
    return _request.get()


def is_syncing():
    return _syncing.get()


@contextlib.contextmanager
def syncing():
    tok = _syncing.set(True)
    try:
        yield
    finally:
        _syncing.reset(tok)


def mark_deleting(kind, pk):
    """A project/user is being deleted: signal handlers leave its cascade alone."""
    _deleting.set(_deleting.get() | {(kind, pk)})


def is_deleting(kind, pk):
    return (kind, pk) in _deleting.get()


def unmark_deleting(kind, pk):
    _deleting.set(_deleting.get() - {(kind, pk)})
