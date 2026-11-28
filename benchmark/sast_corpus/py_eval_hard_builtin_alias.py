# ruff: noqa
# EXPECT: CWE-95


def run_indirect(payload: str):
    evaluator = eval
    return evaluator(payload)
