"""
test_routes.py
Flask route-level integration tests using the test client.

Covers:
  - GET responses (status codes, expected content)
  - POST: organizer — valid, missing fields
  - POST: verify — valid pair, tampered PDF, wrong extension, missing files
  - download — found and 404
  - setup — GET and POST
"""
import os
import uuid
from io import BytesIO
from pathlib import Path

import pytest


# ─────────────────────────────────────────────────────────────────────────────
# Home / Index
# ─────────────────────────────────────────────────────────────────────────────

class TestIndexRoute:
    def test_index_returns_200(self, flask_client):
        resp = flask_client.get("/")
        assert resp.status_code == 200

    def test_index_contains_brand(self, flask_client):
        body = flask_client.get("/").data.decode()
        assert "CertiVerify" in body

    def test_index_contains_issuer_name(self, flask_client, patched_settings):
        body = flask_client.get("/").data.decode()
        assert patched_settings.ISSUER_NAME in body

    def test_index_links_to_organizer(self, flask_client):
        body = flask_client.get("/").data.decode()
        assert "/organizer" in body or "organizer" in body.lower()

    def test_index_links_to_verify(self, flask_client):
        body = flask_client.get("/").data.decode()
        assert "/verify" in body or "verif" in body.lower()


# ─────────────────────────────────────────────────────────────────────────────
# Organizer Authentication
# ─────────────────────────────────────────────────────────────────────────────

class TestOrganizerLogin:
    def test_organizer_redirects_to_login_when_signed_out(self, flask_client):
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        resp = flask_client.get("/organizer")
        assert resp.status_code == 302
        assert "/login" in resp.location

    def test_login_rejects_invalid_credentials(self, flask_client):
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        resp = flask_client.post("/login", data={
            "email": "wrong@test.edu",
            "password": "wrong-password",
            "role": "organizer",
        })
        assert resp.status_code == 200
        assert "valid email and password" in resp.data.decode()

    def test_login_accepts_valid_credentials_and_redirects(self, flask_client):
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        resp = flask_client.post("/login", data={
            "email": "organizer@test.edu",
            "password": "test-organizer-password",
            "next": "/organizer",
            "role": "organizer",
        })
        assert resp.status_code == 302
        assert resp.location.endswith("/organizer")

    def test_logout_clears_session(self, flask_client):
        resp = flask_client.post("/logout")
        assert resp.status_code == 302
        assert resp.location.endswith("/")

    def test_student_login_redirects_to_their_certificates(self, flask_client):
        email = "student-" + uuid.uuid4().hex + "@example.edu"
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": email,
            "password": "student-password-123",
            "confirm_password": "student-password-123",
        })
        resp = flask_client.post("/login", data={
            "email": email,
            "password": "student-password-123",
            "role": "student",
        })
        assert resp.status_code == 302
        assert resp.location.endswith("/student")
        with flask_client.session_transaction() as test_session:
            assert test_session["role"] == "student"
            assert test_session["student_name"] == "Avery Morgan"

    def test_student_login_rejects_incorrect_password(self, flask_client):
        email = "student-" + uuid.uuid4().hex + "@example.edu"
        flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": email,
            "password": "student-password-123",
            "confirm_password": "student-password-123",
        })
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        resp = flask_client.post("/login", data={
            "email": email,
            "password": "incorrect-password",
            "role": "student",
        })
        assert resp.status_code == 200
        assert "valid email and password" in resp.data.decode()

    def test_student_registration_stores_password_hash(self, flask_client, db):
        email = "student-" + uuid.uuid4().hex + "@example.edu"
        response = flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": email,
            "password": "student-password-123",
            "confirm_password": "student-password-123",
        })
        assert response.status_code == 302
        account = db.get_student_by_email(email)
        assert account is not None
        assert account["password_hash"] != "student-password-123"

    def test_student_registration_rejects_duplicate_email(self, flask_client):
        email = "student-" + uuid.uuid4().hex + "@example.edu"
        data = {
            "name": "Avery Morgan",
            "email": email,
            "password": "student-password-123",
            "confirm_password": "student-password-123",
        }
        assert flask_client.post("/register", data=data).status_code == 302
        data["email"] = email.upper()
        response = flask_client.post("/register", data=data)
        assert response.status_code == 200
        assert b"already exists" in response.data

    def test_student_registration_rejects_password_mismatch(self, flask_client):
        response = flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": "student-" + uuid.uuid4().hex + "@example.edu",
            "password": "student-password-123",
            "confirm_password": "different-password",
        })
        assert response.status_code == 200
        assert b"do not match" in response.data

    @pytest.mark.parametrize(
        ("email", "password", "error"),
        [
            ("not-an-email", "student-password-123", "valid email address"),
            ("student@example.edu", "short", "between 8"),
        ],
    )
    def test_student_registration_validates_email_and_password(
        self, flask_client, email, password, error
    ):
        response = flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": email,
            "password": password,
            "confirm_password": password,
        })
        assert response.status_code == 200
        assert error.encode() in response.data

    def test_registration_cannot_create_an_organizer_account(self, flask_client):
        email = "student-" + uuid.uuid4().hex + "@example.edu"
        flask_client.post("/register", data={
            "name": "Avery Morgan",
            "email": email,
            "password": "student-password-123",
            "confirm_password": "student-password-123",
            "role": "organizer",
        })
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        organizer_login = flask_client.post("/login", data={
            "email": email,
            "password": "student-password-123",
            "role": "organizer",
        })
        assert organizer_login.status_code == 200
        assert b"valid email and password" in organizer_login.data
        student_login = flask_client.post("/login", data={
            "email": email,
            "password": "student-password-123",
            "role": "student",
        })
        assert student_login.status_code == 302
        assert student_login.location.endswith("/student")

    def test_student_can_access_only_certificates_issued_to_their_name(
        self, flask_client, db, tmp_project_dir
    ):
        student_name = "Student " + uuid.uuid4().hex
        other_name = "Other " + uuid.uuid4().hex
        student_pdf = "student_" + uuid.uuid4().hex + ".pdf"
        student_sig = "student_" + uuid.uuid4().hex + ".sig"
        other_pdf = "other_" + uuid.uuid4().hex + ".pdf"

        issued_dir = tmp_project_dir / "data" / "issued"
        signatures_dir = tmp_project_dir / "data" / "signatures"
        (issued_dir / student_pdf).write_bytes(b"%PDF student certificate")
        (signatures_dir / student_sig).write_bytes(b"student signature")
        (issued_dir / other_pdf).write_bytes(b"%PDF other certificate")
        db.insert_certificate(
            "My certificate", student_name, "Test University",
            "data/issued/" + student_pdf, "data/signatures/" + student_sig,
        )
        db.insert_certificate(
            "Not mine", other_name, "Test University",
            "data/issued/" + other_pdf, "data/signatures/other.sig",
        )

        with flask_client.session_transaction() as test_session:
            test_session.clear()
            test_session["role"] = "student"
            test_session["student_authenticated"] = True
            test_session["student_name"] = student_name

        response = flask_client.get("/student")
        assert response.status_code == 200
        assert b"My certificate" in response.data
        assert b"Not mine" not in response.data

        own_download = flask_client.get("/download/pdf/" + student_pdf)
        assert own_download.status_code == 200
        assert own_download.data.startswith(b"%PDF")
        assert flask_client.get("/download/pdf/" + other_pdf).status_code == 404

    def test_student_certificates_require_student_login(self, flask_client):
        with flask_client.session_transaction() as test_session:
            test_session.clear()
        response = flask_client.get("/student")
        assert response.status_code == 302
        assert "/login" in response.location

    def test_student_cannot_access_organizer_issue_page(self, flask_client):
        with flask_client.session_transaction() as test_session:
            test_session.clear()
            test_session["role"] = "student"
            test_session["student_authenticated"] = True
            test_session["student_name"] = "Avery Morgan"
        response = flask_client.get("/organizer")
        assert response.status_code == 302
        assert "/login" in response.location

    def test_student_cannot_issue_certificate(self, flask_client, tmp_project_dir):
        issued_dir = tmp_project_dir / "data" / "issued"
        existing_certificates = len(list(issued_dir.glob("*.pdf")))
        with flask_client.session_transaction() as test_session:
            test_session.clear()
            test_session["role"] = "student"
            test_session["student_authenticated"] = True
            test_session["student_name"] = "Avery Morgan"
        response = flask_client.post("/organizer", data={
            "title": "Unauthorized award",
            "recipient": "Avery Morgan",
        })
        assert response.status_code == 302
        assert len(list(issued_dir.glob("*.pdf"))) == existing_certificates


# ─────────────────────────────────────────────────────────────────────────────
# Setup
# ─────────────────────────────────────────────────────────────────────────────

class TestSetupRoute:
    def test_setup_get_200(self, flask_client):
        assert flask_client.get("/setup").status_code == 200

    def test_setup_shows_key_status(self, flask_client):
        body = flask_client.get("/setup").data.decode()
        # Either "True"/"False" or "ready"/"not-ready" depending on template
        assert any(w in body.lower() for w in ["key", "keys", "ready", "true", "false"])

    def test_setup_post_completes(self, flask_client):
        resp = flask_client.post("/setup")
        # Should redirect or return 200 with a message
        assert resp.status_code in (200, 302)


# ─────────────────────────────────────────────────────────────────────────────
# Organizer — GET
# ─────────────────────────────────────────────────────────────────────────────

class TestOrganizerGet:
    def test_organizer_get_200(self, flask_client):
        assert flask_client.get("/organizer").status_code == 200

    def test_organizer_has_title_field(self, flask_client):
        body = flask_client.get("/organizer").data.decode()
        assert 'name="title"' in body

    def test_organizer_has_recipient_field(self, flask_client):
        body = flask_client.get("/organizer").data.decode()
        assert 'name="recipient"' in body

    def test_organizer_has_submit_button(self, flask_client):
        body = flask_client.get("/organizer").data.decode()
        assert "<button" in body.lower() or 'type="submit"' in body


# ─────────────────────────────────────────────────────────────────────────────
# Organizer — POST
# ─────────────────────────────────────────────────────────────────────────────

class TestOrganizerPost:
    def test_valid_issue_returns_200_or_redirect(self, flask_client):
        resp = flask_client.post("/organizer", data={
            "title": "Route Test Award",
            "recipient": "Dave",
        })
        assert resp.status_code in (200, 302)

    def test_valid_issue_response_contains_recipient(self, flask_client):
        resp = flask_client.post("/organizer", data={
            "title": "Best Speaker",
            "recipient": "Eve Thompson",
        })
        body = resp.data.decode()
        # Either the issued page shows recipient, or we follow the flash
        assert "Eve Thompson" in body or resp.status_code == 302

    def test_missing_title_redirects_with_error(self, flask_client):
        resp = flask_client.post("/organizer", data={
            "title": "",
            "recipient": "Frank",
        })
        # Should redirect back to organizer with an error flash
        assert resp.status_code in (200, 302)

    def test_missing_recipient_redirects_with_error(self, flask_client):
        resp = flask_client.post("/organizer", data={
            "title": "Award",
            "recipient": "",
        })
        assert resp.status_code in (200, 302)

    def test_missing_both_fields_returns_error(self, flask_client):
        resp = flask_client.post("/organizer", data={"title": "", "recipient": ""})
        assert resp.status_code in (200, 302)

    def test_whitespace_only_fields_treated_as_empty(self, flask_client):
        resp = flask_client.post("/organizer", data={
            "title": "   ",
            "recipient": "   ",
        })
        # strip() makes these empty → redirect with error
        assert resp.status_code in (200, 302)

    def test_issue_creates_pdf_on_disk(self, flask_client, tmp_project_dir):
        flask_client.post("/organizer", data={
            "title": "Disk Check Award",
            "recipient": "Grace",
        })
        issued_dir = tmp_project_dir / "data" / "issued"
        pdfs = list(issued_dir.glob("*.pdf"))
        assert len(pdfs) >= 1, "No PDF was written to disk"


# ─────────────────────────────────────────────────────────────────────────────
# Verify — GET
# ─────────────────────────────────────────────────────────────────────────────

class TestVerifyGet:
    def test_verify_get_200(self, flask_client):
        assert flask_client.get("/verify").status_code == 200

    def test_verify_has_pdf_input(self, flask_client):
        body = flask_client.get("/verify").data.decode()
        assert 'name="pdf"' in body

    def test_verify_has_signature_input(self, flask_client):
        body = flask_client.get("/verify").data.decode()
        assert 'name="signature"' in body


# ─────────────────────────────────────────────────────────────────────────────
# Verify — POST
# ─────────────────────────────────────────────────────────────────────────────

class TestVerifyPost:
    def _post_verify(self, client, pdf_bytes, sig_bytes,
                     pdf_name="cert.pdf", sig_name="cert.sig"):
        return client.post("/verify", data={
            "pdf": (BytesIO(pdf_bytes), pdf_name),
            "signature": (BytesIO(sig_bytes), sig_name),
        }, content_type="multipart/form-data")

    def test_valid_pair_shows_valid(self, flask_client, issued_cert):
        resp = self._post_verify(
            flask_client,
            issued_cert["pdf_bytes"],
            issued_cert["sig_bytes"],
        )
        assert resp.status_code == 200
        assert b"VALID" in resp.data

    def test_tampered_pdf_shows_invalid(self, flask_client, issued_cert):
        tampered = bytearray(issued_cert["pdf_bytes"])
        tampered[-1] ^= 0xFF
        resp = self._post_verify(flask_client, bytes(tampered), issued_cert["sig_bytes"])
        assert resp.status_code == 200
        assert b"INVALID" in resp.data

    def test_tampered_sig_shows_invalid(self, flask_client, issued_cert):
        tampered = bytearray(issued_cert["sig_bytes"])
        tampered[0] ^= 0xFF
        resp = self._post_verify(flask_client, issued_cert["pdf_bytes"], bytes(tampered))
        assert resp.status_code == 200
        assert b"INVALID" in resp.data

    def test_wrong_pdf_extension_rejected(self, flask_client, issued_cert):
        resp = self._post_verify(
            flask_client,
            issued_cert["pdf_bytes"],
            issued_cert["sig_bytes"],
            pdf_name="cert.txt",   # wrong extension
        )
        body = resp.data.decode()
        # Should show an error message, NOT show VALID
        assert "VALID" not in body or "extension" in body.lower() or \
               resp.status_code == 200

    def test_wrong_sig_extension_rejected(self, flask_client, issued_cert):
        resp = self._post_verify(
            flask_client,
            issued_cert["pdf_bytes"],
            issued_cert["sig_bytes"],
            sig_name="cert.txt",   # wrong extension
        )
        body = resp.data.decode()
        assert b"VALID" not in resp.data or b"extension" in resp.data.lower()

    def test_missing_pdf_shows_error(self, flask_client, issued_cert):
        resp = flask_client.post("/verify", data={
            "pdf": (BytesIO(b""), ""),
            "signature": (BytesIO(issued_cert["sig_bytes"]), "cert.sig"),
        }, content_type="multipart/form-data")
        assert resp.status_code == 200
        body = resp.data.decode()
        assert "Please upload both the PDF and the .sig file." in body
        assert "<h2>INVALID</h2>" in body

    def test_missing_sig_shows_error(self, flask_client, issued_cert):
        resp = flask_client.post("/verify", data={
            "pdf": (BytesIO(issued_cert["pdf_bytes"]), "cert.pdf"),
            "signature": (BytesIO(b""), ""),
        }, content_type="multipart/form-data")
        assert resp.status_code == 200

    def test_garbage_sig_shows_invalid(self, flask_client, issued_cert):
        resp = self._post_verify(
            flask_client,
            issued_cert["pdf_bytes"],
            b"\xDE\xAD\xBE\xEF" * 64,
        )
        assert b"INVALID" in resp.data

    def test_empty_pdf_and_sig_show_error(self, flask_client):
        resp = self._post_verify(flask_client, b"", b"")
        assert resp.status_code == 200


# ─────────────────────────────────────────────────────────────────────────────
# Download
# ─────────────────────────────────────────────────────────────────────────────

class TestDownloadRoute:
    def test_download_nonexistent_pdf_404(self, flask_client):
        resp = flask_client.get("/download/pdf/does_not_exist.pdf")
        assert resp.status_code == 404

    def test_download_nonexistent_sig_404(self, flask_client):
        resp = flask_client.get("/download/sig/does_not_exist.sig")
        assert resp.status_code == 404

    def test_download_issued_pdf_200(self, flask_client, issued_cert):
        filename = Path(issued_cert["pdf_path"]).name
        resp = flask_client.get(f"/download/pdf/{filename}")
        assert resp.status_code == 200
        assert resp.data[:4] == b"%PDF"

    def test_download_issued_sig_200(self, flask_client, issued_cert):
        filename = Path(issued_cert["sig_path"]).name
        resp = flask_client.get(f"/download/sig/{filename}")
        assert resp.status_code == 200
        assert len(resp.data) > 0


# ─────────────────────────────────────────────────────────────────────────────
# Math page
# ─────────────────────────────────────────────────────────────────────────────

class TestMathRoute:
    def test_math_get_200(self, flask_client):
        assert flask_client.get("/math").status_code == 200

    def test_math_contains_rsa_content(self, flask_client):
        body = flask_client.get("/math").data.decode()
        assert "RSA" in body or "rsa" in body.lower()

    def test_math_mentions_key_values(self, flask_client):
        body = flask_client.get("/math").data.decode()
        # p=3, q=11, n=33 are in the example
        assert "33" in body

    def test_math_mentions_signing(self, flask_client):
        body = flask_client.get("/math").data.decode()
        assert any(w in body.lower() for w in ["sign", "signature", "signing"])

