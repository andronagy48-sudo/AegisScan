# ruff: noqa
# EXPECT: CWE-295
import ssl


def build_tls_context():
    return ssl._create_unverified_context()
