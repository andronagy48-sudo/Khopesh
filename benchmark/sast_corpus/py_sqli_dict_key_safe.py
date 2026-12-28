# ruff: noqa
# EXPECT: NONE
import sqlite3


def run_safe_query(conn: sqlite3.Connection, uid: str) -> list[tuple]:
    queries = {
        "by_id": "SELECT * FROM users WHERE id = ?",
        "user": f"SELECT * FROM users WHERE name = {uid}",
    }
    cur = conn.cursor()
    cur.execute(queries["by_id"], (uid,))
    return cur.fetchall()
