# ruff: noqa
# EXPECT: CWE-78
from os import system as run_shell


def inspect_file(filename: str) -> int:
    return run_shell(f"cat {filename}")
