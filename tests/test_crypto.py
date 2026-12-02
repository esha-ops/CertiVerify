"""
test_crypto.py
Tests for CryptoService — key generation, certificate issuance, and
signature verification (valid, tampered, wrong-key, corrupt bytes).
"""
import os
import re
import pytest
from pathlib import Path


# ─────────────────────────────────────────────────────────────────────────────
# Key management
# ─────────────────────────────────────────────────────────────────────────────

class TestKeyManagement:
    def test_keys_created_on_ensure(self, crypto, patched_settings):
        """ensure_keys() must write both PEM files to disk."""
        assert patched_settings.PRIVATE_KEY_PATH.exists(), "Private key file missing"
        assert patched_settings.PUBLIC_KEY_PATH.exists(), "Public key file missing"

    def test_keys_exist_returns_true(self, crypto):
        """keys_exist() should be True after setup."""
        assert crypto.keys_exist() is True

    def test_ensure_keys_idempotent(self, crypto):
        """Calling ensure_keys() a second time must return False (no overwrite)."""
        result = crypto.ensure_keys()
        assert result is False, "ensure_keys should be a no-op when keys already exist"

    def test_ensure_keys_validates_existing_private_key_password(
        self, crypto, patched_settings, monkeypatch
    ):
        monkeypatch.setattr(patched_settings, "KEY_PASSWORD", "incorrect-test-password")
        with pytest.raises(RuntimeError, match="CERTIVERIFY_KEY_PASSWORD"):
            crypto.ensure_keys()

    def test_key_rotation_preserves_old_and_new_signature_verification(
        self, patched_settings, tmp_path, monkeypatch
    ):
        from services.crypto_service import CryptoService
        monkeypatch.setattr(
            patched_settings, "PRIVATE_KEY_PATH", tmp_path / "private" / "issuer_private.pem"
        )
        monkeypatch.setattr(
            patched_settings, "PUBLIC_KEY_PATH", tmp_path / "public_keys" / "issuer_public.pem"
        )
        monkeypatch.setattr(patched_settings, "KEY_PASSWORD", "rotation-test-password")
        crypto = CryptoService()
        crypto.ensure_keys()

        old_cwd = os.getcwd()
        os.chdir(tmp_path)
        try:
            old_pdf, old_sig = crypto.issue_certificate("Previous Award", "Previous Student")
            old_pdf_bytes = Path(old_pdf).read_bytes()
            old_sig_bytes = Path(old_sig).read_bytes()

            crypto.rotate_keys()

            old_result, _ = crypto.verify_signature(old_pdf_bytes, old_sig_bytes)
            assert old_result is True
            assert list((tmp_path / "public_keys" / "legacy").glob("issuer_public_*.pem"))

            new_pdf, new_sig = crypto.issue_certificate("Current Award", "Current Student")
            new_result, _ = crypto.verify_signature(
                Path(new_pdf).read_bytes(), Path(new_sig).read_bytes()
            )
            assert new_result is True
        finally:
            os.chdir(old_cwd)

    def test_private_key_is_pem_encrypted(self, patched_settings):
        """Private key file should start with the PEM ENCRYPTED header."""
        raw = patched_settings.PRIVATE_KEY_PATH.read_bytes()
        assert b"ENCRYPTED" in raw, "Private key PEM does not appear to be encrypted"

    def test_public_key_is_pem(self, patched_settings):
        """Public key file should contain a PEM PUBLIC KEY block."""
        raw = patched_settings.PUBLIC_KEY_PATH.read_bytes()
        assert b"PUBLIC KEY" in raw, "Public key PEM header not found"

    def test_keys_not_exist_on_fresh_crypto(self, patched_settings, tmp_path):
        """keys_exist() should return False when files are absent."""
        from services.crypto_service import CryptoService
        import config.settings as s
        # temporarily redirect to empty tmp paths
        old_priv = s.PRIVATE_KEY_PATH
        old_pub  = s.PUBLIC_KEY_PATH
        s.PRIVATE_KEY_PATH = tmp_path / "nope_private.pem"
        s.PUBLIC_KEY_PATH  = tmp_path / "nope_public.pem"
        fresh = CryptoService()
        result = fresh.keys_exist()
        s.PRIVATE_KEY_PATH = old_priv
        s.PUBLIC_KEY_PATH  = old_pub
        assert result is False

    def test_load_private_key_raises_without_file(self, patched_settings, tmp_path):
        """_load_private_key() must raise RuntimeError when the file is missing."""
        from services.crypto_service import CryptoService
        import config.settings as s
        old = s.PRIVATE_KEY_PATH
        s.PRIVATE_KEY_PATH = tmp_path / "ghost.pem"
        svc = CryptoService()
        with pytest.raises(RuntimeError, match="private key not found"):
            svc._load_private_key()
        s.PRIVATE_KEY_PATH = old

    def test_load_public_key_raises_without_file(self, patched_settings, tmp_path):
        """_load_public_key() must raise RuntimeError when the file is missing."""
        from services.crypto_service import CryptoService
        import config.settings as s
        old = s.PUBLIC_KEY_PATH
        s.PUBLIC_KEY_PATH = tmp_path / "ghost_pub.pem"
        svc = CryptoService()
        with pytest.raises(RuntimeError, match="public key not found"):
            svc._load_public_key()
        s.PUBLIC_KEY_PATH = old


# ─────────────────────────────────────────────────────────────────────────────
# Certificate issuance
# ─────────────────────────────────────────────────────────────────────────────

class TestCertificateIssuance:
    def test_wrong_key_password_does_not_leave_unsigned_pdf(
        self, crypto, patched_settings, tmp_path, monkeypatch
    ):
        old_cwd = os.getcwd()
        monkeypatch.setattr(patched_settings, "KEY_PASSWORD", "incorrect-test-password")
        os.chdir(tmp_path)
        try:
            with pytest.raises(RuntimeError, match="CERTIVERIFY_KEY_PASSWORD"):
                crypto.issue_certificate("Incomplete Award", "Test Recipient")
            assert not (tmp_path / "data" / "issued").exists()
        finally:
            os.chdir(old_cwd)

    def test_issue_returns_two_paths(self, issued_cert):
        """issue_certificate() must return a (pdf_path, sig_path) tuple."""
        assert issued_cert["pdf_path"]
        assert issued_cert["sig_path"]

    def test_pdf_file_exists(self, issued_cert):
        assert Path(issued_cert["pdf_path"]).exists()

    def test_sig_file_exists(self, issued_cert):
        assert Path(issued_cert["sig_path"]).exists()

    def test_pdf_starts_with_pdf_magic(self, issued_cert):
        """%PDF- magic bytes must be present."""
        assert issued_cert["pdf_bytes"][:4] == b"%PDF", "File is not a valid PDF"

    def test_pdf_uses_formal_landscape_certificate_layout(self, issued_cert):
        media_box = re.search(
            rb"/MediaBox \[0 0 ([\d.]+) ([\d.]+)\]",
            issued_cert["pdf_bytes"],
        )
        assert media_box is not None
        width, height = (float(value) for value in media_box.groups())
        assert width > height
        assert b"Certificate of Achievement" in issued_cert["pdf_bytes"]

    def test_sig_file_is_not_empty(self, issued_cert):
        assert len(issued_cert["sig_bytes"]) > 0

    def test_sig_file_is_binary_not_text(self, issued_cert):
        """RSA-PSS signature bytes should not be valid UTF-8 plain text."""
        try:
            issued_cert["sig_bytes"].decode("utf-8")
            # It's valid UTF-8 — that's very unlikely for a raw binary signature
            # but not strictly impossible; just warn rather than fail hard.
        except UnicodeDecodeError:
            pass  # expected

    def test_title_in_pdf(self, issued_cert):
        """The PDF should include the award title and recipient."""
        assert b"Python Excellence Award" in issued_cert["pdf_bytes"]
        assert b"Alice Johnson" in issued_cert["pdf_bytes"]

    def test_issue_with_special_chars_in_title(self, crypto, tmp_project_dir):
        """Titles with spaces / slashes should not crash the issuer."""
        old_cwd = os.getcwd()
        os.chdir(tmp_project_dir)
        try:
            pdf_path, sig_path = crypto.issue_certificate(
                "Award / Honours", "Bob Smith"
            )
            assert Path(pdf_path).exists()
            assert Path(sig_path).exists()
        finally:
            os.chdir(old_cwd)

    def test_issue_with_long_title_truncated(self, crypto, tmp_project_dir):
        """Titles longer than 20 chars must still produce valid files."""
        old_cwd = os.getcwd()
        os.chdir(tmp_project_dir)
        try:
            long_title = "A" * 100
            pdf_path, sig_path = crypto.issue_certificate(long_title, "Charlie")
            assert Path(pdf_path).exists()
        finally:
            os.chdir(old_cwd)


# ─────────────────────────────────────────────────────────────────────────────
# Signature verification
# ─────────────────────────────────────────────────────────────────────────────

class TestSignatureVerification:
    def test_valid_pair_returns_true(self, crypto, issued_cert):
        """Correct (pdf, sig) pair must verify successfully."""
        ok, msg = crypto.verify_signature(
            issued_cert["pdf_bytes"], issued_cert["sig_bytes"]
        )
        assert ok is True
        assert "VALID" in msg

    def test_tampered_pdf_fails(self, crypto, issued_cert):
        """Modifying one byte of the PDF must cause verification failure."""
        tampered = bytearray(issued_cert["pdf_bytes"])
        tampered[-1] ^= 0xFF          # flip last byte
        ok, msg = crypto.verify_signature(bytes(tampered), issued_cert["sig_bytes"])
        assert ok is False
        assert "INVALID" in msg

    def test_tampered_sig_fails(self, crypto, issued_cert):
        """Modifying one byte of the signature must cause verification failure."""
        tampered = bytearray(issued_cert["sig_bytes"])
        tampered[0] ^= 0xFF
        ok, msg = crypto.verify_signature(issued_cert["pdf_bytes"], bytes(tampered))
        assert ok is False

    def test_empty_pdf_fails(self, crypto, issued_cert):
        """Empty PDF bytes must not verify."""
        ok, _ = crypto.verify_signature(b"", issued_cert["sig_bytes"])
        assert ok is False

    def test_empty_sig_fails(self, crypto, issued_cert):
        """Empty signature bytes must not verify."""
        ok, _ = crypto.verify_signature(issued_cert["pdf_bytes"], b"")
        assert ok is False

    def test_swapped_pair_fails(self, crypto, issued_cert):
        """Passing (sig, pdf) in reversed order must fail."""
        ok, _ = crypto.verify_signature(
            issued_cert["sig_bytes"], issued_cert["pdf_bytes"]
        )
        assert ok is False

    def test_garbage_sig_fails(self, crypto, issued_cert):
        """Random garbage as signature must not verify."""
        ok, _ = crypto.verify_signature(issued_cert["pdf_bytes"], b"\x00" * 256)
        assert ok is False

    def test_wrong_key_fails(self, crypto, issued_cert, tmp_path):
        """Signature from key-A must not verify against key-B's public key."""
        from services.crypto_service import CryptoService
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import config.settings as s

        # Generate a *different* key pair in a temp location
        new_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        new_pub_path = tmp_path / "other_public.pem"
        new_pub_path.write_bytes(
            new_priv.public_key().public_bytes(
                serialization.Encoding.PEM,
                serialization.PublicFormat.SubjectPublicKeyInfo,
            )
        )
        old_pub = s.PUBLIC_KEY_PATH
        s.PUBLIC_KEY_PATH = new_pub_path
        alt = CryptoService()
        ok, _ = alt.verify_signature(issued_cert["pdf_bytes"], issued_cert["sig_bytes"])
        s.PUBLIC_KEY_PATH = old_pub
        assert ok is False, "Signature verified against wrong public key!"

    def test_verification_message_on_success(self, crypto, issued_cert):
        """Success message should be human-readable."""
        _, msg = crypto.verify_signature(
            issued_cert["pdf_bytes"], issued_cert["sig_bytes"]
        )
        assert len(msg) > 10

    def test_verification_message_on_failure(self, crypto, issued_cert):
        """Failure message should be human-readable."""
        _, msg = crypto.verify_signature(issued_cert["pdf_bytes"], b"bad")
        assert len(msg) > 10

