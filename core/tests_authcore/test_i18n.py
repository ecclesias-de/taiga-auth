"""Backend messages in the request language (Accept-Language, like taiga-front sends it)."""
import json
import os
import subprocess
import sys

import pytest

pytestmark = pytest.mark.django_db

TOOLS = os.path.join(os.path.dirname(__file__), "..", "..", "deploy", "tools", "i18n.py")


def test_translations_complete_and_compiled():
    """Every _("...") has a German translation and the committed .mo matches the .po."""
    r = subprocess.run([sys.executable, TOOLS, "check"], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("lang, text", [("de", "Diese Anmeldemethode ist deaktiviert."),
                                        ("en", "This login method is disabled.")])
def test_middleware_message_in_request_language(client, lang, text):
    """The middleware answers before Django's LocaleMiddleware: it activates the language itself."""
    r = client.post("/api/v1/auth", json.dumps({"type": "normal", "username": "x", "password": "y"}),
                    content_type="application/json", HTTP_ACCEPT_LANGUAGE=lang)
    assert r.status_code == 403
    assert r.json()["_error_message"] == text
