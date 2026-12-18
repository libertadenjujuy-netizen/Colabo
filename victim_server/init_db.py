#!/usr/bin/env python3
"""Inicializa users.db con datos de PRUEBA benignos para el laboratorio.

La base de datos no se versiona (ver .gitignore). Ejecutar una vez tras clonar:
    python3 init_db.py

Las credenciales de abajo son FICTICIAS y solo para pruebas locales del CTF lab.
Deben coincidir con las que siembra el Dockerfile (y con el HTML del panel
admin) para que el WALKTHROUGH funcione igual en local que en Docker.
"""
import os
import sqlite3

DB_PATH = os.path.join(os.path.dirname(__file__), "users.db")

TEST_USERS = [
    # (username, password, email, full_name, phone) — espejo del Dockerfile
    ("admin",  "P@ssw0rd123!",   "admin@company.com",      "Admin User",    "555-0001"),
    ("jdoe",   "Summer2024!",    "john.doe@company.com",   "John Doe",      "555-0002"),
    ("msmith", "Qwerty#2024",    "mary.smith@company.com", "Mary Smith",    "555-0003"),
    ("rjones", "Monday!99",      "robert.jones@company.com","Robert Jones", "555-0004"),
    ("lbrown", "Chocolate1!",    "lisa.brown@company.com", "Lisa Brown",    "555-0005"),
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
