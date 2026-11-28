# ruff: noqa
# EXPECT: CWE-502
import yaml


def parse_config(stream: str):
    return yaml.load(stream, Loader=yaml.Loader)
