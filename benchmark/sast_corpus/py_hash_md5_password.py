# ruff: noqa
# EXPECT: CWE-327
import hashlib


def hash_user_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()
