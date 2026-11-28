# ruff: noqa
# EXPECT: CWE-502
import pickle


def decode_session(blob: bytes):
    return pickle.loads(blob)
