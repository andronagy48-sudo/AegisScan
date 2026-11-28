# ruff: noqa
# EXPECT: CWE-330
import random
import string


def generate_session_token(length: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(random.choice(alphabet) for _ in range(length))
