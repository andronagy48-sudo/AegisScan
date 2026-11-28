# ruff: noqa
# EXPECT: NONE
import ast


def parse_config_value(raw: str):
    return ast.literal_eval(raw)
