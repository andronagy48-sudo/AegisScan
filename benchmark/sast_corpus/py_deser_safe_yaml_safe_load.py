# ruff: noqa
# EXPECT: NONE
import yaml


def parse_safe_configs(stream: str):
    first = yaml.safe_load(stream)
    second = yaml.load(stream, Loader=yaml.SafeLoader)
    return first, second
