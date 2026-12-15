from cryptography.fernet import Fernet
from django.test import override_settings
from django.test.client import RequestFactory

from taiga_contrib_authcore import crypto
from taiga_contrib_authcore.netutil import client_ip


def test_encrypt_roundtrip_and_rotation(settings):
    old, new = Fernet.generate_key().decode(), Fernet.generate_key().decode()
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "ENC_KEYS": [old]}
    token = crypto.encrypt("geheim")
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "ENC_KEYS": [new, old]}
    assert crypto.decrypt(token) == "geheim"
    rotated = crypto.rotate(token)
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "ENC_KEYS": [new]}
    assert crypto.decrypt(rotated) == "geheim"


def test_client_ip_trusts_only_configured_proxies(settings):
    rf = RequestFactory()
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "TRUSTED_PROXIES": []}
    r = rf.get("/", REMOTE_ADDR="172.20.0.2", HTTP_X_FORWARDED_FOR="10.99.0.1")
    assert client_ip(r) == "172.20.0.2"      # spoofed XFF is ignored
    settings.TAIGA_AUTH = {**settings.TAIGA_AUTH, "TRUSTED_PROXIES": ["172.20.0.0/16"]}
    r = rf.get("/", REMOTE_ADDR="172.20.0.2", HTTP_X_FORWARDED_FOR="1.2.3.4, 198.51.100.7")
    assert client_ip(r) == "198.51.100.7"    # rightmost untrusted hop
