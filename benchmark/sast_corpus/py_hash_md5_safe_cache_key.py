# ruff: noqa
# EXPECT: NONE
import hashlib


def build_cache_key(url: str) -> str:
    cache_key = hashlib.md5(url.encode("utf-8")).hexdigest()
    return cache_key
