# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def find_account(conn: sqlite3.Connection, account_id: str):
    cur = conn.cursor()
    query = f"SELECT * FROM accounts WHERE id = {account_id}"
    cur.execute(query)
    return cur.fetchone()
