# ruff: noqa
# EXPECT: NONE
import ssl
import requests


def fetch_api_safe(url: str):
    ctx = ssl.create_default_context()
    return requests.get(url, verify=True, timeout=5), ctx
