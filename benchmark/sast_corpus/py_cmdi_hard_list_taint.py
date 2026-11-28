# ruff: noqa
# EXPECT: CWE-78
import os


def cleanup_path(target: str) -> int:
    cmds = [f"rm -rf {target}"]
    return os.system(cmds[0])
