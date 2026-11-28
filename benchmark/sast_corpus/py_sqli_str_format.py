# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def delete_session(conn: sqlite3.Connection, token: str):
    cur = conn.cursor()
    cur.execute("DELETE FROM sessions WHERE token = '{}'".format(token))
