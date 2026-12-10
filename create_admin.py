# Run this script once from your computer to create the first admin.
# Set DATABASE_URL as an environment variable before running.
import os
import getpass
import hashlib
import psycopg2

database_url = os.getenv("DATABASE_URL")
if not database_url:
    raise SystemExit("DATABASE_URL environment variable is missing.")

username = input("Admin username: ").strip()
password = getpass.getpass("Admin password (minimum 12 characters): ")

if len(username) < 3:
    raise SystemExit("Username must contain at least 3 characters.")
if len(password) < 12:
    raise SystemExit("Choose a password with at least 12 characters.")

salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
stored = salt.hex() + "$" + digest.hex()

conn = psycopg2.connect(database_url)
try:
    with conn.cursor() as cur:
        cur.execute(
            "INSERT INTO public.users (username, password_hash, role) "
            "VALUES (%s, %s, 'admin')",
            (username, stored),
        )
    conn.commit()
finally:
    conn.close()

print("Admin account created. Keep the credentials private.")
