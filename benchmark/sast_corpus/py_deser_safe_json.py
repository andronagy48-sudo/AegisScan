# ruff: noqa
# EXPECT: NONE
import json


def decode_payload(raw: str):
    return json.loads(raw)
