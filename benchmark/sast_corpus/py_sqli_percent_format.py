# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def lookup_by_email(conn: sqlite3.Connection, email: str):
    cur = conn.cursor()
    cur.execute("SELECT id FROM users WHERE email = '%s'" % email)
    return cur.fetchone()
