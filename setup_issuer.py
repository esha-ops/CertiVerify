from services.crypto_service import CryptoService

crypto = CryptoService()
created = crypto.ensure_keys()
print("Keys created." if created else "Keys already exist; nothing changed.")
