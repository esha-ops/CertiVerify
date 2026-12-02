"""
conftest.py – shared pytest fixtures for CertiVerify tests.

Creates a fully isolated temporary environment (keys, DB, data dirs)
so tests never touch real production files.
"""
import os
import sys
import tempfile
import shutil
from pathlib import Path
from io import BytesIO

import pytest

# ── Make the project root importable ─────────────────────────────────────────
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


@pytest.fixture(scope="session")
def tmp_project_dir():
    """
    Session-scoped temp directory that acts as a sandboxed CertiVerify root.
    Contains:  private/, public_keys/, data/
    """
    tmp = Path(tempfile.mkdtemp(prefix="certiverify_test_"))
    (tmp / "private").mkdir()
    (tmp / "public_keys").mkdir()
    (tmp / "data" / "issued").mkdir(parents=True)
    (tmp / "data" / "signatures").mkdir(parents=True)
    yield tmp
    shutil.rmtree(tmp, ignore_errors=True)


@pytest.fixture(scope="session")
def patched_settings(tmp_project_dir):
    """
    Monkey-patches config.settings so all services use the temp directory.
    Returns the patched settings module.
    """
    import config.settings as s
    s.PRIVATE_KEY_PATH = tmp_project_dir / "private" / "issuer_private.pem"
    s.PUBLIC_KEY_PATH  = tmp_project_dir / "public_keys" / "issuer_public.pem"
    s.DATABASE_PATH    = tmp_project_dir / "data" / "certiverify.db"
    s.KEY_PASSWORD     = "test-password-123"
    s.ISSUER_NAME      = "Test University"
    s.ORGANIZER_EMAIL  = "organizer@test.edu"
    s.ORGANIZER_PASSWORD = "test-organizer-password"
    return s


@pytest.fixture(scope="session")
def crypto(patched_settings):
    """A CryptoService wired to the temp environment (keys generated once)."""
    from services.crypto_service import CryptoService
    svc = CryptoService()
    svc.ensure_keys()
    return svc


@pytest.fixture(scope="session")
def db(patched_settings):
    """A Database wired to the temp environment (schema created once)."""
    from services.db import Database
    database = Database()
    database.init_db()
    return database


@pytest.fixture(scope="session")
def issued_cert(crypto, tmp_project_dir):
    """
    Issues one real certificate (session-scoped) so integration tests
    can reuse the PDF bytes and sig bytes without re-generating.
    """
    old_cwd = os.getcwd()
    os.chdir(tmp_project_dir)
    try:
        pdf_path, sig_path = crypto.issue_certificate(
            "Python Excellence Award", "Alice Johnson"
        )
        pdf_path = Path(pdf_path).resolve()
        sig_path = Path(sig_path).resolve()
        pdf_bytes = pdf_path.read_bytes()
        sig_bytes = sig_path.read_bytes()
    finally:
        os.chdir(old_cwd)
    return {"pdf_bytes": pdf_bytes, "sig_bytes": sig_bytes,
            "pdf_path": pdf_path, "sig_path": sig_path}


@pytest.fixture()
def flask_client(patched_settings, tmp_project_dir, monkeypatch):
    """
    A Flask test client for route-level tests.
    Sets TESTING=True and uses temp dirs via patched settings.
    """
    # Import *after* settings are patched
    import app as app_module
    app_module.app.config["TESTING"] = True
    app_module.app.config["WTF_CSRF_ENABLED"] = False
    monkeypatch.setattr(app_module.app, "root_path", str(tmp_project_dir))
    monkeypatch.setattr(app_module.app, "template_folder", str(ROOT / "templates"))
    with app_module.app.test_client() as client:
        old_cwd = os.getcwd()
        os.chdir(tmp_project_dir)
        try:
            with client.session_transaction() as test_session:
                test_session["organizer_authenticated"] = True
                test_session["organizer_email"] = patched_settings.ORGANIZER_EMAIL
                test_session["role"] = "organizer"
            yield client
        finally:
            os.chdir(old_cwd)

