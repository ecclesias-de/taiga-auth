"""Symmetric encryption for secrets in the DB (client secrets, TOTP secrets)."""
from cryptography.fernet import Fernet, MultiFernet, InvalidToken
from django.core.exceptions import ImproperlyConfigured

from . import conf


def _fernet():
    keys = conf.get("ENC_KEYS")
    if isinstance(keys, str):
        keys = [k.strip() for k in keys.split(",") if k.strip()]
    if not keys:
        raise ImproperlyConfigured("TAIGA_AUTH['ENC_KEYS'] / TAIGA_AUTH_ENC_KEY is not set")
    return MultiFernet([Fernet(k.encode() if isinstance(k, str) else k) for k in keys])


def encrypt(value: str) -> str:
    return _fernet().encrypt(value.encode()).decode()


def decrypt(token: str) -> str:
    try:
        return _fernet().decrypt(token.encode()).decode()
    except InvalidToken as e:
        raise ImproperlyConfigured("secret cannot be decrypted (wrong TAIGA_AUTH_ENC_KEY?)") from e


def rotate(token: str) -> str:
    """Re-encrypts with the first (newest) key."""
    return _fernet().rotate(token.encode()).decode()
