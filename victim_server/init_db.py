#!/usr/bin/env python3
"""Inicializa users.db con datos de PRUEBA benignos para el laboratorio.

La base de datos no se versiona (ver .gitignore). Ejecutar una vez tras clonar:
    python3 init_db.py

Las credenciales de abajo son FICTICIAS y solo para pruebas locales del CTF lab.
"""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

TEST_USERS = [
    # (username, password, email, full_name, phone)
    ("admin",     "Admin!2024#Lab", "admin@lab.local",     "Lab Administrator", "+54-000-000-0001"),
    ("test_user", "UserPass123!",   "test_user@lab.local", "Test User",         "+54-000-000-0002"),
    ("jdoe",      "Spring#2024",    "jdoe@lab.local",       "John Doe",          "+54-000-000-0003"),
    ("asmith",    "Qa!Passw0rd",    "asmith@lab.local",     "Alice Smith",       "+54-000-000-0004"),
    ("guest",     "guest1234",      "guest@lab.local",      "Guest Account",     "+54-000-000-0005"),
]


def main():
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            full_name TEXT,
            phone TEXT,
            ip_address TEXT,
            created_at TEXT
        )
    """)
    conn.execute("DELETE FROM users")
    conn.executemany(
        "INSERT INTO users (username, password, email, full_name, phone) VALUES (?,?,?,?,?)",
        TEST_USERS,
    )
    conn.commit()
    n = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    conn.close()
    print(f"[+] users.db inicializada con {n} usuarios de prueba en {DB_PATH}")


if __name__ == "__main__":
    main()
