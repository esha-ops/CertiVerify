import os
from pathlib import Path
from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")

SECRET_KEY = os.getenv("SECRET_KEY")
KEY_PASSWORD = os.getenv("CERTIVERIFY_KEY_PASSWORD", "")
ISSUER_NAME = os.getenv("CERTIVERIFY_ISSUER_NAME", "Demo Issuer")
ORGANIZER_EMAIL = os.getenv("CERTIVERIFY_ORGANIZER_EMAIL", "organizer@demo.edu")
ORGANIZER_PASSWORD = os.getenv("CERTIVERIFY_ORGANIZER_PASSWORD", "")

PRIVATE_KEY_PATH = BASE_DIR / "private" / "issuer_private.pem"
PUBLIC_KEY_PATH = BASE_DIR / "public_keys" / "issuer_public.pem"
DATABASE_PATH = BASE_DIR / "data" / "certiverify.db"

