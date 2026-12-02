# CertiVerify (Flask + SQLite)

Local-first certificate issuing and verification web app.

- Organizer issues a landscape, print-ready PDF certificate and downloads a detached RSA-PSS signature (.sig).
- Verifier uploads the original PDF and matching .sig to verify authenticity.
- Includes a small-number RSA math lesson (p=3, q=11).

## Setup (Windows PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Edit `.env` and set the organizer password, session secret, and issuer name.
`CERTIVERIFY_KEY_PASSWORD` must match the password used to create the existing
issuer private key; changing it does not re-encrypt or replace that key. When
keys are rotated, the previous public key is archived under `public_keys/legacy`
so certificates signed with earlier keys remain verifiable.

Set `CERTIVERIFY_ORGANIZER_PASSWORD` and `SECRET_KEY` before starting. Generate a
secret key with:

```powershell
python -c "import secrets; print(secrets.token_urlsafe(32))"
```

Copy the output into `SECRET_KEY` in `.env`. Organizer credentials are separate
from student registration; student passwords are stored as salted password hashes
in SQLite.

## Initialize keys and database

Start the app and sign in with the configured organizer credentials. Open **Setup**
to generate the RSA key pair and initialize the SQLite database.

```powershell
python app.py
```

Open http://127.0.0.1:5000

## Student accounts

On the sign-in page, choose **Student** and use **Create an account** to register
with a full name, email, and password. Passwords must be at least 8 characters;
email addresses must be unique. After registration, sign in with that email and
password. Organizer accounts cannot be created through student registration.

## Verify a certificate

1. Go to Organizer, fill the form, click Issue Certificate.
2. Download the PDF and the .sig file.
3. Go to Verifier, upload both files, click Verify.

The student page lists certificates matching the full registered name (case
insensitive) and allows downloading the PDF and signature. Registration does not
verify ownership of a name; use an identity-verification process before relying
on this demo for private certificate access.

The `.env`, local keys, database, and generated certificate files are excluded
from Git by `.gitignore`. Keep backups of the database and preserve the same
signing key to keep existing certificate signatures verifiable.

## Run tests

```powershell
python -m pytest -q
```
