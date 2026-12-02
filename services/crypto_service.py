import os
import uuid
from datetime import datetime
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import BestAvailableEncryption
from fpdf import FPDF
from config import settings

class CryptoService:
    def keys_exist(self):
        return settings.PRIVATE_KEY_PATH.exists() and settings.PUBLIC_KEY_PATH.exists()

    def ensure_keys(self):
        if self.keys_exist():
            self._load_private_key()
            self._load_public_key()
            return False
        os.makedirs(settings.PRIVATE_KEY_PATH.parent, exist_ok=True)
        os.makedirs(settings.PUBLIC_KEY_PATH.parent, exist_ok=True)
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            BestAvailableEncryption(settings.KEY_PASSWORD.encode()),
        )
        public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        settings.PRIVATE_KEY_PATH.write_bytes(private_pem)
        settings.PUBLIC_KEY_PATH.write_bytes(public_pem)
        return True

    def rotate_keys(self):
        if not self.keys_exist():
            raise RuntimeError("Both issuer keys must exist before rotating them.")

        old_private_pem = settings.PRIVATE_KEY_PATH.read_bytes()
        old_public_pem = settings.PUBLIC_KEY_PATH.read_bytes()
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        new_private_pem = private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            BestAvailableEncryption(settings.KEY_PASSWORD.encode()),
        )
        new_public_pem = private_key.public_key().public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        serialization.load_pem_private_key(
            new_private_pem, password=settings.KEY_PASSWORD.encode()
        )
        serialization.load_pem_public_key(new_public_pem)

        rotation_id = datetime.now().strftime("%Y%m%d%H%M%S") + "_" + uuid.uuid4().hex[:8]
        private_archive = settings.PRIVATE_KEY_PATH.parent / "legacy"
        public_archive = settings.PUBLIC_KEY_PATH.parent / "legacy"
        private_archive.mkdir(parents=True, exist_ok=True)
        public_archive.mkdir(parents=True, exist_ok=True)
        (private_archive / f"issuer_private_{rotation_id}.pem").write_bytes(old_private_pem)
        (public_archive / f"issuer_public_{rotation_id}.pem").write_bytes(old_public_pem)

        private_temp = settings.PRIVATE_KEY_PATH.with_name(
            f".{settings.PRIVATE_KEY_PATH.name}.{rotation_id}.tmp"
        )
        public_temp = settings.PUBLIC_KEY_PATH.with_name(
            f".{settings.PUBLIC_KEY_PATH.name}.{rotation_id}.tmp"
        )
        private_temp.write_bytes(new_private_pem)
        public_temp.write_bytes(new_public_pem)
        try:
            os.replace(private_temp, settings.PRIVATE_KEY_PATH)
            os.replace(public_temp, settings.PUBLIC_KEY_PATH)
        except Exception:
            settings.PRIVATE_KEY_PATH.write_bytes(old_private_pem)
            settings.PUBLIC_KEY_PATH.write_bytes(old_public_pem)
            raise
        finally:
            private_temp.unlink(missing_ok=True)
            public_temp.unlink(missing_ok=True)

        return rotation_id

    def _load_private_key(self):
        if not settings.PRIVATE_KEY_PATH.exists():
            raise RuntimeError("Issuer private key not found. Run setup first.")
        try:
            return serialization.load_pem_private_key(
                settings.PRIVATE_KEY_PATH.read_bytes(),
                password=settings.KEY_PASSWORD.encode(),
            )
        except ValueError as error:
            raise RuntimeError(
                "Could not decrypt issuer private key. Check that "
                "CERTIVERIFY_KEY_PASSWORD matches the password used to create it."
            ) from error

    def _load_public_key(self):
        if not settings.PUBLIC_KEY_PATH.exists():
            raise RuntimeError("Issuer public key not found. Run setup first.")
        return serialization.load_pem_public_key(settings.PUBLIC_KEY_PATH.read_bytes())

    def issue_certificate(self, title, recipient):
        private_key = self._load_private_key()
        os.makedirs("data/issued", exist_ok=True)
        os.makedirs("data/signatures", exist_ok=True)
        safe_title = title[:20].replace(' ', '_').replace('/', '_')
        pdf_path = os.path.join("data/issued", f"certificate_{safe_title}.pdf")
        sig_path = os.path.join("data/signatures", f"certificate_{safe_title}.sig")

        pdf = FPDF(orientation="L", unit="mm", format="A4")
        pdf.set_margins(22, 18, 22)
        pdf.set_auto_page_break(False)
        pdf.add_page()
        page_width = pdf.w
        page_height = pdf.h
        navy = (35, 51, 76)
        gold = (176, 139, 73)
        muted = (103, 111, 124)

        pdf.set_fill_color(255, 254, 250)
        pdf.rect(0, 0, page_width, page_height, style="F")
        pdf.set_draw_color(*gold)
        pdf.set_line_width(1.1)
        pdf.rect(9, 9, page_width - 18, page_height - 18)
        pdf.set_line_width(0.35)
        pdf.rect(13, 13, page_width - 26, page_height - 26)

        pdf.set_fill_color(*gold)
        for x in (20, page_width - 20):
            for y in (20, page_height - 20):
                pdf.ellipse(x - 1.4, y - 1.4, 2.8, 2.8, style="F")

        pdf.set_text_color(*navy)
        pdf.set_font("Times", "B", 13)
        pdf.set_xy(24, 23)
        pdf.cell(page_width - 48, 8, settings.ISSUER_NAME, align="C")

        pdf.set_draw_color(*gold)
        pdf.set_line_width(0.7)
        pdf.line(page_width / 2 - 25, 36, page_width / 2 + 25, 36)

        pdf.set_text_color(*navy)
        pdf.set_font("Times", "B", 30)
        pdf.set_xy(24, 42)
        pdf.cell(page_width - 48, 15, "Certificate of Achievement", align="C")

        pdf.set_text_color(*gold)
        pdf.set_font("Helvetica", "B", 10)
        pdf.set_xy(24, 60)
        pdf.cell(page_width - 48, 6, "PRESENTED WITH HONOR", align="C")

        pdf.set_text_color(*muted)
        pdf.set_font("Helvetica", "", 12)
        pdf.set_xy(24, 75)
        pdf.cell(page_width - 48, 7, "This certificate is proudly presented to", align="C")

        recipient_font_size = 30
        pdf.set_font("Times", "B", recipient_font_size)
        while pdf.get_string_width(recipient) > page_width - 72 and recipient_font_size > 20:
            recipient_font_size -= 1
            pdf.set_font("Times", "B", recipient_font_size)
        pdf.set_text_color(*navy)
        pdf.set_xy(28, 87)
        pdf.cell(page_width - 56, 14, recipient, align="C")

        pdf.set_draw_color(*gold)
        pdf.set_line_width(0.6)
        pdf.line(page_width / 2 - 38, 106, page_width / 2 + 38, 106)

        pdf.set_text_color(*muted)
        pdf.set_font("Helvetica", "", 11)
        pdf.set_xy(28, 112)
        pdf.cell(page_width - 56, 7, "in recognition of achievement in", align="C")

        title_font_size = 19
        pdf.set_font("Times", "B", title_font_size)
        while pdf.get_string_width(title) > page_width - 72 and title_font_size > 14:
            title_font_size -= 1
            pdf.set_font("Times", "B", title_font_size)
        pdf.set_text_color(*navy)
        pdf.set_xy(30, 122)
        pdf.multi_cell(
            page_width - 60,
            9,
            title,
            align="C",
            new_x="LMARGIN",
            new_y="NEXT",
        )

        seal_x = page_width / 2
        seal_y = 153
        pdf.set_draw_color(*gold)
        pdf.set_line_width(0.7)
        pdf.ellipse(seal_x - 8, seal_y - 8, 16, 16)
        pdf.set_line_width(0.3)
        pdf.ellipse(seal_x - 5.8, seal_y - 5.8, 11.6, 11.6)
        pdf.set_text_color(*navy)
        pdf.set_font("Times", "B", 9)
        pdf.set_xy(seal_x - 5.8, seal_y - 2.8)
        pdf.cell(11.6, 5.6, "CV", align="C")

        issued_date = datetime.now().strftime("%B %d, %Y")
        signature_y = 169
        pdf.set_draw_color(148, 151, 158)
        pdf.set_line_width(0.35)
        pdf.line(48, signature_y, 118, signature_y)
        pdf.line(page_width - 118, signature_y, page_width - 48, signature_y)

        pdf.set_text_color(*navy)
        pdf.set_font("Times", "B", 9)
        pdf.set_xy(48, signature_y + 3)
        pdf.cell(70, 5, settings.ISSUER_NAME, align="C")
        pdf.set_xy(page_width - 118, signature_y + 3)
        pdf.cell(70, 5, issued_date, align="C")
        pdf.set_text_color(*muted)
        pdf.set_font("Helvetica", "B", 7)
        pdf.set_xy(48, signature_y + 8)
        pdf.cell(70, 5, "AUTHORIZED ISSUER", align="C")
        pdf.set_xy(page_width - 118, signature_y + 8)
        pdf.cell(70, 5, "DATE OF ISSUE", align="C")

        pdf.set_text_color(*gold)
        pdf.set_font("Helvetica", "", 7)
        pdf.set_xy(24, 188)
        pdf.cell(page_width - 48, 5, "DIGITALLY SIGNED  |  RSA-PSS / SHA-256", align="C")

        pdf.set_title(f"Certificate of Achievement - {title}")
        pdf.set_author(settings.ISSUER_NAME)
        pdf.set_subject(f"Presented to {recipient}")
        pdf.output(pdf_path)

        with open(pdf_path, "rb") as pdf_file:
            pdf_bytes = pdf_file.read()
        signature = private_key.sign(
            pdf_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        with open(sig_path, "wb") as f:
            f.write(signature)
        return str(pdf_path), str(sig_path)

    def verify_signature(self, pdf_bytes, signature_bytes):
        public_key_paths = [settings.PUBLIC_KEY_PATH]
        legacy_directory = settings.PUBLIC_KEY_PATH.parent / "legacy"
        if legacy_directory.exists():
            public_key_paths.extend(sorted(legacy_directory.glob("issuer_public_*.pem")))

        for public_key_path in public_key_paths:
            try:
                public_key = serialization.load_pem_public_key(public_key_path.read_bytes())
                public_key.verify(
                    signature_bytes,
                    pdf_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256(),
                )
                return True, "Signature is VALID: the PDF matches the issuer public key."
            except (InvalidSignature, OSError, TypeError, ValueError):
                continue
        return False, "Signature is INVALID or the PDF/signature pair does not match."

