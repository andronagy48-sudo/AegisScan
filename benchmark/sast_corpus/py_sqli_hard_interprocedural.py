# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def _build_user_query(uid: str) -> str:
    return f"SELECT * FROM users WHERE id = {uid}"


def load_user(conn: sqlite3.Connection, uid: str):
    cur = conn.cursor()
    q = _build_user_query(uid)
    cur.execute(q)
    return cur.fetchone()
