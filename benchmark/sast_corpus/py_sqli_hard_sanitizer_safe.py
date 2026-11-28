# ruff: noqa
# EXPECT: NONE
import sqlite3

ALLOWED_COLS = {"created_at", "username", "email"}


def list_users_sorted(conn: sqlite3.Connection, sort_col: str):
    if sort_col not in ALLOWED_COLS:
        raise ValueError("Invalid sort column")
    cur = conn.cursor()
    cur.execute(f"SELECT id, username FROM users ORDER BY {sort_col}")
    return cur.fetchall()
