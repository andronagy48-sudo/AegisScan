# ruff: noqa
# EXPECT: CWE-95


def evaluate_formula(expr: str):
    return eval(expr)
