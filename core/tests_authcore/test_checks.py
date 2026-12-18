"""authcore.W011: active users without a login policy (before authcore_rollout)."""
import pytest
from django.core import checks
from django.core.management import call_command

from tests import factories as f
from taiga_contrib_authcore.checks import check_users_without_policy

pytestmark = pytest.mark.django_db


def ids():
    return {m.id for m in check_users_without_policy()}


def test_w011_until_rollout():
    f.UserFactory.create(is_active=True)
    assert "authcore.W011" in ids()
    msg = check_users_without_policy()[0]
    assert msg.level == checks.WARNING and "authcore_rollout" in msg.hint
    call_command("authcore_rollout")
    assert "authcore.W011" not in ids()


def test_w011_ignores_inactive_users():
    f.UserFactory.create(is_active=False)
    assert "authcore.W011" not in ids()
