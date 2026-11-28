# ruff: noqa
# EXPECT: NONE
import sqlite3


def get_user_safe(conn: sqlite3.Connection, username: str):
    cur = conn.cursor()
    cur.execute("SELECT id, email FROM users WHERE username = ?", (username,))
    return cur.fetchall()
