"""Shared pytest fixtures for all plugin tests (on top of Taiga's tests.conftest)."""
import functools

import pytest


class _JsonCaller:
    def __init__(self, client):
        self.client = client

    def __getattr__(self, name):
        return functools.partial(getattr(self.client, name), content_type="application/json")


@pytest.fixture
def client():
    from django.test.client import Client

    class _Client(Client):
        @property
        def json(self):
            return _JsonCaller(self)

    return _Client()
