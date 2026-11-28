# ruff: noqa
# EXPECT: NONE
import shlex
import subprocess


def echo_message_safe(message: str) -> None:
    subprocess.run(f"echo {shlex.quote(message)}", shell=True, check=True)
