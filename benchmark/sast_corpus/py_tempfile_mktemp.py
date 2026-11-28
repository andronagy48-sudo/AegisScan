# ruff: noqa
# EXPECT: CWE-377
import tempfile


def allocate_temp_path() -> str:
    return tempfile.mktemp(prefix="export_")
