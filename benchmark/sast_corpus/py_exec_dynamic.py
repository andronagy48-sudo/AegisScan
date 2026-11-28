# ruff: noqa
# EXPECT: CWE-95


def run_plugin(code: str) -> None:
    exec(code)
