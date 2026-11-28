# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def run_named_query(conn: sqlite3.Connection, uid: str):
    cur = conn.cursor()
    queries = {"by_id": f"SELECT * FROM users WHERE id = {uid}"}
    cur.execute(queries["by_id"])
    return cur.fetchone()
