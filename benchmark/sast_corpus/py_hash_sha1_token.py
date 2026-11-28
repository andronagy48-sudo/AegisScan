# ruff: noqa
# EXPECT: CWE-327
import hashlib


def sign_auth_token(auth_token: str) -> str:
    return hashlib.sha1(auth_token.encode("utf-8")).hexdigest()
