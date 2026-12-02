import sqlite3
from config import settings

class Database:
    def exists(self):
        return settings.DATABASE_PATH.exists()

    def init_db(self):
        settings.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(settings.DATABASE_PATH)
        conn.execute("""CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            recipient TEXT NOT NULL,
            issuer TEXT NOT NULL,
            pdf_path TEXT NOT NULL,
            sig_path TEXT NOT NULL,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )""")
        conn.commit()
        conn.close()

    def insert_certificate(self, title, recipient, issuer, pdf_path, sig_path):
        conn = sqlite3.connect(settings.DATABASE_PATH)
        conn.execute("INSERT INTO certificates (title, recipient, issuer, pdf_path, sig_path) VALUES (?,?,?,?,?)",
                     (title, recipient, issuer, pdf_path, sig_path))
        conn.commit()
        conn.close()
