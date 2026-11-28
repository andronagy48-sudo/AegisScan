# ruff: noqa
# EXPECT: NONE
import subprocess


def ping_host_safe(host: str) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(["ping", "-c", "1", host], shell=False, check=True)
