"""Acceptance tests #6, #7, #18 (authcore)."""
import requests

from conftest import API


def test_06_normal_login_forbidden_for_everyone():
    for username in ("admin", "alice", "nobody"):
        r = requests.post(f"{API}/auth", json={"type": "normal", "username": username, "password": "x"})
        assert r.status_code == 403, r.text
        assert "auth_token" not in r.text


def test_07_register_forbidden():
    for t in ("public", "private"):
        r = requests.post(f"{API}/auth/register", json={
            "type": t, "username": "x", "password": "Passwort-lang-123", "email": "x@freelancer.test",
            "full_name": "X", "accepted_terms": True, "token": "00000000-0000-0000-0000-000000000000"})
        assert r.status_code == 403, r.text


def test_18_application_header_not_accepted(admin_token):
    assert requests.get(f"{API}/users/me", headers={"Authorization": "Application abc"}).status_code == 401
    assert requests.get(f"{API}/application-tokens").status_code == 404
    assert requests.get(f"{API}/users/me", headers={"Authorization": f"Bearer {admin_token}"}).status_code == 200
