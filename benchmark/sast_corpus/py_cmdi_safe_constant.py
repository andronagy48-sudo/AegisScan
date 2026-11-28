# ruff: noqa
# EXPECT: NONE
import os
import subprocess


def show_status() -> None:
    os.system("uname -a")
    subprocess.run("echo ready", shell=True, check=True)
