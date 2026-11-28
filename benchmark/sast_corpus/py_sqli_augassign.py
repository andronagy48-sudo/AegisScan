# ruff: noqa
# EXPECT: CWE-89
import sqlite3


def search_orders(conn: sqlite3.Connection, status: str):
    cur = conn.cursor()
    sql = "SELECT id, total FROM orders WHERE "
    sql += f"status = '{status}'"
    cur.execute(sql)
    return cur.fetchall()
