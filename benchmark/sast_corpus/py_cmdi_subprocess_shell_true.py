# ruff: noqa
# EXPECT: CWE-78
import subprocess


def list_directory(folder: str) -> bytes:
    return subprocess.check_output(f"ls -la {folder}", shell=True)
