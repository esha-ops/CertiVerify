import os
import hmac
import re
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, flash, send_file, abort, session
from werkzeug.utils import secure_filename
from werkzeug.security import check_password_hash, generate_password_hash
from urllib.parse import urljoin, urlparse
from services.crypto_service import CryptoService
from services.db import Database
from config import settings

app = Flask(__name__, template_folder="templates", static_folder="static")
if not settings.SECRET_KEY:
    raise RuntimeError("SECRET_KEY must be configured in the environment.")
app.secret_key = settings.SECRET_KEY

crypto = CryptoService()
db = Database()

ALLOWED_PDF = {".pdf"}
ALLOWED_SIG = {".sig"}
EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def _ext(filename):
    return os.path.splitext(filename)[1].lower()


def _valid_email(email):
    return len(email) <= 254 and EMAIL_PATTERN.fullmatch(email) is not None


def _is_safe_next_url(target):
    if not target:
        return False
    host_url = urlparse(request.host_url)
    redirect_url = urlparse(urljoin(request.host_url, target))
    return redirect_url.scheme in ("http", "https") and redirect_url.netloc == host_url.netloc


def organizer_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("organizer_authenticated") or session.get("role") != "organizer":
            return redirect(url_for("login", next=request.full_path if request.query_string else request.path))
        return view(*args, **kwargs)
    return wrapped


def student_login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if not session.get("student_authenticated") or session.get("role") != "student":
            return redirect(url_for("login", next=request.full_path if request.query_string else request.path))
        return view(*args, **kwargs)
    return wrapped


@app.context_processor
def inject_auth_state():
    return {
        "organizer_authenticated": session.get("organizer_authenticated", False),
        "student_authenticated": session.get("student_authenticated", False),
        "authenticated_role": session.get("role", ""),
        "organizer_email": session.get("organizer_email", ""),
        "student_email": session.get("student_email", ""),
    }


@app.route("/")
def index():
    return render_template("index.html", issuer=settings.ISSUER_NAME)


@app.route("/login", methods=["GET", "POST"])
def login():
    if session.get("role") == "organizer" and session.get("organizer_authenticated"):
        return redirect(url_for("organizer"))
    if session.get("role") == "student" and session.get("student_authenticated"):
        return redirect(url_for("student_home"))

    error = None
    role_selected = "student"
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        valid_password_input = 0 < len(password) <= 1024
        role = request.form.get("role", "")
        role_selected = role if role in ("student", "organizer") else "student"
        valid_email = _valid_email(email)
        if role == "organizer":
            valid_email = valid_email and hmac.compare_digest(email, settings.ORGANIZER_EMAIL.lower())
            valid_password = bool(settings.ORGANIZER_PASSWORD) and valid_password_input and hmac.compare_digest(
                password, settings.ORGANIZER_PASSWORD
            )
            destination = url_for("organizer")
        elif role == "student":
            student = db.get_student_by_email(email) if valid_email else None
            valid_password = (
                bool(student)
                and valid_password_input
                and check_password_hash(student["password_hash"], password)
            )
            destination = url_for("student_home")
        else:
            valid_email = False
            valid_password = False
            destination = url_for("login")
        if valid_email and valid_password:
            session.clear()
            session["role"] = role
            session.permanent = True
            if role == "organizer":
                session["organizer_authenticated"] = True
                session["organizer_email"] = settings.ORGANIZER_EMAIL
            else:
                session["student_authenticated"] = True
                session["student_email"] = student["email"]
                session["student_name"] = student["name"]
            next_url = request.form.get("next") or request.args.get("next")
            if role == "organizer" and _is_safe_next_url(next_url):
                return redirect(next_url)
            if role == "student" and _is_safe_next_url(next_url) and urlparse(next_url).path == "/verify":
                return redirect(next_url)
            return redirect(destination)
        error = "Please choose a role and enter a valid email and password."

    return render_template(
        "login.html",
        error=error,
        next_url=request.args.get("next", ""),
        role_selected=role_selected,
    )


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    name = ""
    email = ""
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or len(name) > 120:
            error = "Enter your name (up to 120 characters)."
        elif not _valid_email(email):
            error = "Enter a valid email address."
        elif not password or len(password) < 8 or len(password) > 1024:
            error = "Password must be between 8 and 1024 characters."
        elif password != confirm_password:
            error = "Password and confirmation do not match."
        else:
            password_hash = generate_password_hash(password)
            if db.create_student(name, email, password_hash):
                flash("Account created. Sign in with your new student account.", "success")
                return redirect(url_for("login"))
            error = "An account with that email address already exists."

    return render_template("register.html", error=error, name=name, email=email)


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been signed out.", "success")
    return redirect(url_for("index"))


@app.route("/setup", methods=["GET", "POST"])
@organizer_login_required
def setup():
    message = None
    if request.method == "POST":
        try:
            crypto.ensure_keys()
            db.init_db()
            message = "Setup complete. Keys and database are ready."
        except Exception as e:
            message = f"Setup failed: {e}"
    return render_template(
        "setup.html",
        message=message,
        keys_ready=crypto.keys_exist(),
        db_ready=db.exists(),
    )


@app.route("/organizer", methods=["GET", "POST"])
@organizer_login_required
def organizer():
    if request.method == "POST":
        title = request.form.get("title", "").strip()
        recipient = request.form.get("recipient", "").strip()
        if not title or not recipient:
            flash("Title and recipient are required.", "error")
            return redirect(url_for("organizer"))
        try:
            pdf_path, sig_path = crypto.issue_certificate(title, recipient)
            db.insert_certificate(title, recipient, settings.ISSUER_NAME, pdf_path, sig_path)
            flash("Certificate issued successfully!", "success")
            return render_template(
                "issued.html",
                title=title,
                recipient=recipient,
                pdf_file=os.path.basename(pdf_path),
                sig_file=os.path.basename(sig_path),
            )
        except Exception as e:
            flash(f"Issuing failed: {e}", "error")
            return redirect(url_for("organizer"))
    return render_template("organizer.html")


@app.route("/student")
@student_login_required
def student_home():
    certificates = db.certificates_for_recipient(session["student_name"])
    for certificate in certificates:
        certificate["pdf_file"] = os.path.basename(certificate["pdf_path"])
        certificate["sig_file"] = os.path.basename(certificate["sig_path"])
    return render_template(
        "student_certificates.html",
        certificates=certificates,
        student_name=session["student_name"],
    )


@app.route("/download/<kind>/<filename>")
def download(kind, filename):
    if kind not in ("pdf", "sig"):
        abort(404)
    if session.get("role") == "organizer" and session.get("organizer_authenticated"):
        pass
    elif session.get("role") == "student" and session.get("student_authenticated"):
        column = "pdf_path" if kind == "pdf" else "sig_path"
        owns_certificate = any(
            os.path.basename(certificate[column]) == secure_filename(filename)
            for certificate in db.certificates_for_recipient(session.get("student_name", ""))
        )
        if not owns_certificate:
            abort(404)
    else:
        abort(404)

    folder = "data/issued" if kind == "pdf" else "data/signatures"
    path = os.path.join(folder, secure_filename(filename))
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True)


@app.route("/verify", methods=["GET", "POST"])
def verify():
    result = None
    if request.method == "POST":
        pdf = request.files.get("pdf")
        sig = request.files.get("signature")
        if not pdf or not sig or not pdf.filename or not sig.filename:
            result = {"ok": False, "message": "Please upload both the PDF and the .sig file."}
        elif _ext(pdf.filename) not in ALLOWED_PDF:
            result = {"ok": False, "message": "PDF file must have a .pdf extension."}
        elif _ext(sig.filename) not in ALLOWED_SIG:
            result = {"ok": False, "message": "Signature file must have a .sig extension."}
        else:
            pdf_bytes = pdf.read()
            sig_bytes = sig.read()
            ok, message = crypto.verify_signature(pdf_bytes, sig_bytes)
            result = {"ok": ok, "message": message}
    return render_template("verify.html", result=result)


@app.route("/math")
def math_page():
    return render_template("math.html")


if __name__ == "__main__":
    app.run(debug=True)
