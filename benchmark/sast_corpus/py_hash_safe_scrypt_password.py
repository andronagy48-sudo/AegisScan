# ruff: noqa
# EXPECT: NONE
import hashlib


def hash_password_strong(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=16384, r=8, p=1)
