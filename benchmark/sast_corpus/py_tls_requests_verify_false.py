# ruff: noqa
# EXPECT: CWE-295
import requests


def fetch_api(url: str):
    return requests.get(url, verify=False, timeout=5)
