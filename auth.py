"""Password hashing and HMAC session token utilities using Python stdlib."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time

_DEFAULT_SECRET = secrets.token_hex(32)


def _get_secret() -> bytes:
    return os.environ.get("SESSION_SECRET", _DEFAULT_SECRET).encode("utf-8")


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"{base64.b64encode(salt).decode()}:{base64.b64encode(derived).decode()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt_b64, hash_b64 = stored.split(":", 1)
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(hash_b64)
        derived = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
        return hmac.compare_digest(derived, expected)
    except Exception:
        return False


def generate_api_key() -> str:
    return f"pg_live_{secrets.token_urlsafe(24)}"


def create_session_token(user_id: int, ttl_seconds: int = 86400 * 7) -> str:
    exp = int(time.time()) + ttl_seconds
    payload = f"{user_id}:{exp}".encode("utf-8")
    sig = hmac.new(_get_secret(), payload, hashlib.sha256).hexdigest()
    token_raw = f"{user_id}:{exp}:{sig}".encode("utf-8")
    return base64.urlsafe_b64encode(token_raw).decode("ascii")


def verify_session_token(token: str) -> int | None:
    try:
        decoded = base64.urlsafe_b64decode(token.encode("ascii")).decode("utf-8")
        user_id_str, exp_str, sig = decoded.split(":", 2)
        if int(exp_str) < int(time.time()):
            return None
        payload = f"{user_id_str}:{exp_str}".encode("utf-8")
        expected_sig = hmac.new(_get_secret(), payload, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected_sig):
            return None
        return int(user_id_str)
    except Exception:
        return None
