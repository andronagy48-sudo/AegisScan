# ruff: noqa
# EXPECT: CWE-78
import subprocess


def _archive_cmd(name: str) -> str:
    return f"tar -czf {name}.tar.gz ."


def archive_project(name: str) -> None:
    subprocess.Popen(_archive_cmd(name), shell=True)
