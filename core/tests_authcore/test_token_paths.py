"""Protection against regressions: new ways to issue tokens in taiga-back fail."""
import os
import textwrap

from django.core import checks

from taiga_contrib_authcore.checks import find_token_issue_sites, unknown_token_issue_sites


def test_no_unknown_token_issue_sites_in_taiga():
    assert unknown_token_issue_sites() == []


def test_system_checks_pass():
    errors = [e for e in checks.run_checks(tags=[checks.Tags.security])
              if e.id.startswith("authcore") and e.level >= checks.ERROR]
    assert errors == []


def test_detects_new_issue_site(tmp_path):
    (tmp_path / "auth").mkdir()
    (tmp_path / "users").mkdir()
    (tmp_path / "users" / "api.py").write_text(textwrap.dedent("""
        from taiga.auth.services import make_auth_response_data
        from taiga.auth.tokens import RefreshToken
        def magic_login(user):
            return make_auth_response_data(user)
        def other(user):
            return str(RefreshToken.for_user(user).access_token)
    """))
    sites = find_token_issue_sites(str(tmp_path))
    assert "users/api.py::magic_login" in sites
    assert "users/api.py::other" in sites
    assert unknown_token_issue_sites(str(tmp_path)) == ["users/api.py::magic_login", "users/api.py::other"]
