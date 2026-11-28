# ruff: noqa
# EXPECT: CWE-330
import random


def generate_password_reset_token() -> str:
    return f"{random.getrandbits(128):032x}"
