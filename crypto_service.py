import os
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

    def _load_private_key(self):
        if not settings.PRIVATE_KEY_PATH.exists():
            raise RuntimeError("Issuer private key not found. Run setup first.")
        return serialization.load_pem_private_key(
            settings.PRIVATE_KEY_PATH.read_bytes(),
            password=settings.KEY_PASSWORD.encode(),
        )

    def _load_public_key(self):
        if not settings.PUBLIC_KEY_PATH.exists():
            raise RuntimeError("Issuer public key not found. Run setup first.")
        return serialization.load_pem_public_key(settings.PUBLIC_KEY_PATH.read_bytes())

    def issue_certificate(self, title, recipient):
        os.makedirs("data/issued", exist_ok=True)
        os.makedirs("data/signatures", exist_ok=True)
        pdf_path = os.path.join("data/issued", f"certificate_{title[:20].replace(' ','_')}.pdf")
        sig_path = os.path.join("data/signatures", f"certificate_{title[:20].replace(' ','_')}.sig")

        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Helvetica", "B", 18)
        pdf.cell(0, 12, "Certificate of Achievement", ln=True, align="C")
        pdf.ln(10)
        pdf.set_font("Helvetica", "", 14)
        pdf.cell(0, 10, f"Awarded to: {recipient}", ln=True, align="C")
        pdf.cell(0, 10, f"For: {title}", ln=True, align="C")
        pdf.ln(10)
        pdf.set_font("Helvetica", "I", 12)
        pdf.cell(0, 10, f"Issued by: {settings.ISSUER_NAME}", ln=True, align="C")
        pdf.output(pdf_path)

        pdf_bytes = open(pdf_path, "rb").read()
        private_key = self._load_private_key()
        signature = private_key.sign(
            pdf_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
        with open(sig_path, "wb") as f:
            f.write(signature)
        return pdf_path, sig_path

    def verify_signature(self, pdf_bytes, signature_bytes):
        try:
            public_key = self._load_public_key()
            public_key.verify(
                signature_bytes,
                pdf_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
            return True, "Signature is VALID: the PDF matches the issuer public key."
        except Exception:
            return False, "Signature is INVALID or the PDF/signature pair does not match."
