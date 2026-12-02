import sqlite3
from contextlib import closing
from config import settings


class Database:
    def exists(self):
        return settings.DATABASE_PATH.exists()

    def init_db(self):
        settings.DATABASE_PATH.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS certificates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                recipient TEXT NOT NULL,
                issuer TEXT NOT NULL,
                pdf_path TEXT NOT NULL,
                sig_path TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")
            conn.execute("""CREATE TABLE IF NOT EXISTS students (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL COLLATE NOCASE UNIQUE,
                password_hash TEXT NOT NULL,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )""")
            conn.commit()

    def create_student(self, name, email, password_hash):
        self.init_db()
        try:
            with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
                conn.execute(
                    "INSERT INTO students (name, email, password_hash) VALUES (?, ?, ?)",
                    (name, email.strip().lower(), password_hash),
                )
                conn.commit()
            return True
        except sqlite3.IntegrityError:
            return False

    def get_student_by_email(self, email):
        self.init_db()
        with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
            conn.row_factory = sqlite3.Row
            row = conn.execute(
                "SELECT id, name, email, password_hash FROM students WHERE email = ? COLLATE NOCASE",
                (email.strip().lower(),),
            ).fetchone()
            return dict(row) if row else None

    def insert_certificate(self, title, recipient, issuer, pdf_path, sig_path):
        with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
            conn.execute(
                "INSERT INTO certificates (title, recipient, issuer, pdf_path, sig_path) VALUES (?,?,?,?,?)",
                (title, recipient, issuer, pdf_path, sig_path),
            )
            conn.commit()

    def all_certificates(self):
        if not self.exists():
            return []
        with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM certificates ORDER BY created_at DESC"
            ).fetchall()
            return [dict(r) for r in rows]

    def certificates_for_recipient(self, recipient):
        if not self.exists() or not recipient or not recipient.strip():
            return []
        with closing(sqlite3.connect(settings.DATABASE_PATH)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                """SELECT * FROM certificates
                   WHERE recipient = ? COLLATE NOCASE
                   ORDER BY created_at DESC""",
                (recipient.strip(),),
            ).fetchall()
            return [dict(r) for r in rows]

