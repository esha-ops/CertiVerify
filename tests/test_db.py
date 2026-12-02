"""
test_db.py
Tests for the Database service — schema creation, insertions, queries.
"""
import pytest
from pathlib import Path


class TestDatabaseInit:
    def test_db_file_exists_after_init(self, db, patched_settings):
        """init_db() must create the SQLite file on disk."""
        assert patched_settings.DATABASE_PATH.exists()

    def test_exists_returns_true(self, db):
        """exists() should return True once the DB is initialised."""
        assert db.exists() is True

    def test_exists_returns_false_for_missing_db(self, patched_settings, tmp_path):
        """exists() should return False when no DB file is present."""
        from services.db import Database
        import config.settings as s
        old = s.DATABASE_PATH
        s.DATABASE_PATH = tmp_path / "ghost.db"
        fresh_db = Database()
        result = fresh_db.exists()
        s.DATABASE_PATH = old
        assert result is False

    def test_init_db_idempotent(self, db):
        """Calling init_db() twice must not raise an error (IF NOT EXISTS)."""
        db.init_db()   # second call — should be safe


class TestCertificateInsertAndQuery:
    CERT_A = ("Python Award",   "Alice",   "Test U", "data/issued/a.pdf",  "data/sigs/a.sig")
    CERT_B = ("Django Workshop","Bob",     "Test U", "data/issued/b.pdf",  "data/sigs/b.sig")

    def test_insert_does_not_raise(self, db):
        db.insert_certificate(*self.CERT_A)   # must not throw

    def test_insert_persists_record(self, db):
        db.insert_certificate(*self.CERT_B)
        rows = db.all_certificates()
        titles = [r["title"] for r in rows]
        assert "Django Workshop" in titles

    def test_find_certificates_for_recipient_case_insensitively(self, db):
        db.insert_certificate("Recipient lookup", "Taylor Student", "Test U", "t.pdf", "t.sig")
        rows = db.certificates_for_recipient("  taylor student ")
        assert any(row["title"] == "Recipient lookup" for row in rows)

    def test_recipient_lookup_does_not_match_partial_names(self, db):
        db.insert_certificate("Exact recipient", "Jordan Lee", "Test U", "j.pdf", "j.sig")
        assert db.certificates_for_recipient("Jordan") == []

    def test_all_certificates_returns_list(self, db):
        rows = db.all_certificates()
        assert isinstance(rows, list)

    def test_all_certificates_have_expected_keys(self, db):
        db.insert_certificate("Flask 101", "Carol", "Test U",
                              "data/p.pdf", "data/p.sig")
        rows = db.all_certificates()
        expected_keys = {"id", "title", "recipient", "issuer",
                         "pdf_path", "sig_path", "created_at"}
        for row in rows:
            assert expected_keys.issubset(row.keys()), \
                f"Row is missing expected keys: {expected_keys - row.keys()}"

    def test_multiple_inserts_all_appear(self, db):
        before = len(db.all_certificates())
        db.insert_certificate("T1", "R1", "I", "p1", "s1")
        db.insert_certificate("T2", "R2", "I", "p2", "s2")
        after = len(db.all_certificates())
        assert after >= before + 2

    def test_insert_with_empty_strings_does_not_crash(self, db):
        """DB should accept empty-ish strings (validation is the app's job)."""
        db.insert_certificate("", "", "", "", "")

    def test_all_certificates_on_empty_db_returns_list(self, patched_settings, tmp_path):
        """all_certificates() on a fresh DB should return [] not raise."""
        from services.db import Database
        import config.settings as s
        old = s.DATABASE_PATH
        s.DATABASE_PATH = tmp_path / "fresh.db"
        fresh = Database()
        fresh.init_db()
        rows = fresh.all_certificates()
        s.DATABASE_PATH = old
        assert rows == []

