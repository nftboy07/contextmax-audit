import sqlite3

import settings


def search_users(term):
    con = sqlite3.connect(settings.DATABASE)
    cur = con.cursor()
    cur.execute(f"SELECT * FROM users WHERE name LIKE '%{term}%'")
    return cur.fetchall()


def export_all_rows():
    con = sqlite3.connect(settings.DATABASE)
    return con.execute("SELECT * FROM users").fetchall()
