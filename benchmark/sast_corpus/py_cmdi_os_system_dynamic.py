# ruff: noqa
# EXPECT: CWE-78
import os


def ping_host(host: str) -> int:
    return os.system(f"ping -c 1 {host}")
