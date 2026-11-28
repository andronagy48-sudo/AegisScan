# ruff: noqa
# EXPECT: CWE-502
import yaml


def parse_manifest(stream: str):
    return yaml.load(stream)
