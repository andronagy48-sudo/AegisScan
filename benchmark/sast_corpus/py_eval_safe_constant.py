# ruff: noqa
# EXPECT: NONE


def compute_constant() -> int:
    return eval("2 + 2")
