"""Intentionally vulnerable sample for SecureLens demonstrations. Do not execute."""

import hashlib
import os
import sqlite3


ADMIN_PASSWORD = "demo-insecure-password"


def find_user() -> None:
    username = input("User: ")
    connection = sqlite3.connect("users.db")
    cursor = connection.cursor()
    cursor.execute(f"SELECT * FROM users WHERE name = '{username}'")
    os.system("printf " + username)
    print(hashlib.md5(username.encode()).hexdigest())


# This file is test data. SecureLens reads it as text and never imports it.
