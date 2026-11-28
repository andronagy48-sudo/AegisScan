# ruff: noqa
# EXPECT: NONE
import hashlib


def compute_etag(body: bytes) -> str:
    etag = hashlib.md5(body, usedforsecurity=False).hexdigest()
    return etag
