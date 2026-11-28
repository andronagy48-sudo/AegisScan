# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def get_user(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute(f"SELECT id, email FROM users WHERE username = '{username}'")
    return cur.fetchall()
