# Run once to create an administrator account.
# Set DB_HOST, DB_USER, DB_PASSWORD, DB_NAME environment variables first.
import os, hashlib, mysql.connector

username = input("Admin username: ").strip()
password = input("Admin password (minimum 12 characters): ")
if len(password) < 12:
    raise SystemExit("Choose at least 12 characters.")

salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
stored = salt.hex() + "$" + digest.hex()

conn = mysql.connector.connect(
    host=os.getenv("DB_HOST", "localhost"),
    user=os.getenv("DB_USER", "root"),
    password=os.getenv("DB_PASSWORD", ""),
    database=os.getenv("DB_NAME", "cybercrime_db")
)
cur = conn.cursor()
cur.execute(
    "INSERT INTO users (username, password_hash, role) VALUES (%s,%s,'admin')",
    (username, stored)
)
conn.commit()
cur.close()
conn.close()
print("Admin account created. Keep the credentials private.")
