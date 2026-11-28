# ruff: noqa
# EXPECT: CWE-78
import os


def grep_logs(pattern: str) -> str:
    cmd = "grep " + pattern + " /var/log/app.log"
    return os.popen(cmd).read()
