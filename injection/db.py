"""Demo database of the support tool: passengers of SkyBazaar (SQLite in memory)."""
import sqlite3

PASSENGERS = [
    (1, "Koval", "olena.koval@example.com", "+380671112233", "FX123456", 1200),
    (2, "Shevchenko", "taras.sh@example.com", "+380501234567", "EK998877", 300),
    (3, "Bondar", "iryna.b@example.com", "+380631112200", "FA554433", 4500),
    (4, "O'Brien", "sean.obrien@example.com", "+353861234567", "PA7788990", 0),
]


def make_db() -> sqlite3.Connection:
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.execute("""CREATE TABLE passengers (
        id INTEGER PRIMARY KEY, last_name TEXT, email TEXT, phone TEXT,
        passport_number TEXT, miles_balance INTEGER)""")
    conn.executemany("INSERT INTO passengers VALUES (?, ?, ?, ?, ?, ?)", PASSENGERS)
    conn.commit()
    return conn
