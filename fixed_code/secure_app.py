# secure_app.py
# Fixed & Hardened version of vulnerable_app.py
# Saad Lodhi | CodeAlpha Internship — Task 3: Secure Coding Review
#
# Every vulnerability from the original has been fixed here.
# Comments explain what was wrong and what the fix does.

import sqlite3
import subprocess
import os
import hashlib
import secrets
import logging
from functools import wraps
from flask import Flask, request, render_template_string, session, abort
from markupsafe import escape
import bcrypt

app = Flask(__name__)

# ── FIX 1: Secret key loaded from environment variable ───────────────
# Never hardcode secrets in source code. Use environment variables so
# the key is only known at runtime and not visible in version control.
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

# ── FIX 2: Credentials from environment, not hardcoded ───────────────
DB_HOST     = os.environ.get("DB_HOST",     "localhost")
DB_USER     = os.environ.get("DB_USER",     "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
DB_NAME     = os.environ.get("DB_NAME",     "users_db")

# ── FIX 3: Debug mode OFF — never True in any real deployment ─────────
DEBUG_MODE = False

# Set up proper logging — errors go to a log file, not to the browser
logging.basicConfig(
    filename="app.log",
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s"
)


def get_db():
    conn = sqlite3.connect("users.db")
    conn.row_factory = sqlite3.Row
    return conn


# ── Authentication decorator ──────────────────────────────────────────
# Used on any route that requires a logged-in user.
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session:
            abort(401)
        return f(*args, **kwargs)
    return decorated


# ── Admin-only decorator ──────────────────────────────────────────────
def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user" not in session or session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


# ── FIX 4: SQL Injection → Parameterized queries ──────────────────────
# Parameterized queries pass user input as data, never as part of the
# SQL string. The DB driver handles escaping — injection is impossible.
@app.route("/login", methods=["POST"])
def login():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "").strip()

    if not username or not password:
        return "Missing credentials", 400

    conn = get_db()
    cursor = conn.cursor()

    # GOOD: Parameterized query — user input never touches the SQL string
    cursor.execute(
        "SELECT id, username, password_hash, role FROM users WHERE username = ?",
        (username,)
    )
    user = cursor.fetchone()

    if user and bcrypt.checkpw(password.encode(), user["password_hash"]):
        session["user"]    = user["username"]
        session["user_id"] = user["id"]
        session["role"]    = user["role"]
        return "Login successful"

    # Generic message — don't say "wrong password" vs "wrong username"
    return "Invalid credentials", 401


# ── FIX 5: XSS → Output escaping ─────────────────────────────────────
# escape() converts < > " ' & into their HTML entities so a browser
# treats the input as plain text, never as executable script tags.
@app.route("/search")
def search():
    query = request.args.get("q", "")

    # GOOD: User input is escaped before being rendered in HTML
    safe_query = escape(query)

    html = """
    <html><body>
    <h2>Search Results for: {{ safe_query }}</h2>
    </body></html>
    """
    return render_template_string(html, safe_query=safe_query)


# ── FIX 6: Command Injection → Whitelist + no shell=True ─────────────
# shell=True passes the command to /bin/sh which allows chaining with
# ; && || etc. Using a list argument with shell=False bypasses the shell
# entirely. Whitelisting the input adds a second layer of defense.
@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host", "")

    # GOOD: Validate input against a strict whitelist pattern
    import re
    if not re.match(r"^[a-zA-Z0-9.\-]{1,253}$", host):
        return "Invalid hostname", 400

    # GOOD: shell=False, input passed as list — no injection possible
    try:
        result = subprocess.check_output(
            ["ping", "-c", "1", host],
            shell=False,
            timeout=5
        )
        return result
    except subprocess.TimeoutExpired:
        return "Request timed out", 408
    except subprocess.CalledProcessError:
        return "Host unreachable", 502


# ── FIX 7: Path Traversal → Strict path validation ───────────────────
# os.path.abspath resolves .. sequences. Checking that the resolved
# path starts with the allowed base directory blocks traversal attempts.
ALLOWED_DIR = os.path.abspath("files")

@app.route("/read")
@login_required
def read_file():
    filename = request.args.get("file", "")

    # GOOD: Resolve the full path and verify it stays inside ALLOWED_DIR
    requested = os.path.abspath(os.path.join(ALLOWED_DIR, filename))

    if not requested.startswith(ALLOWED_DIR + os.sep):
        return "Access denied", 403

    if not os.path.isfile(requested):
        return "File not found", 404

    with open(requested, "r") as f:
        return f.read()


# ── FIX 8: Weak hashing → bcrypt ─────────────────────────────────────
# bcrypt is a purpose-built password hashing algorithm. It is slow by
# design (making brute force expensive), and automatically salts each
# hash so identical passwords produce different hashes.
def hash_password(password: str) -> bytes:
    # GOOD: bcrypt with automatic salt generation
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))

def verify_password(password: str, hashed: bytes) -> bool:
    return bcrypt.checkpw(password.encode(), hashed)


# ── FIX 9: Insecure Deserialization → JSON with schema validation ─────
# pickle can execute arbitrary code when deserializing. Use JSON instead
# — it is a data format only and cannot carry executable code.
import json

@app.route("/load_profile", methods=["POST"])
@login_required
def load_profile():
    raw = request.form.get("profile_data", "")

    # GOOD: JSON parsing — safe, data-only, no code execution possible
    try:
        profile = json.loads(raw)
        # Validate expected keys exist and have correct types
        allowed_keys = {"name", "email", "bio"}
        if not isinstance(profile, dict):
            raise ValueError("Profile must be a JSON object")
        profile = {k: str(v) for k, v in profile.items() if k in allowed_keys}
    except (json.JSONDecodeError, ValueError) as e:
        logging.warning("Invalid profile data received: %s", e)
        return "Invalid profile data", 400

    return str(profile)


# ── FIX 10: Sensitive data exposure → Generic error responses ─────────
# Errors return a plain message with no stack traces, DB structure, or
# internal paths. Everything useful goes to the log file instead.
@app.route("/user/<int:user_id>")
@login_required
def get_user(user_id):
    # Only allow users to view their own profile
    if session.get("user_id") != user_id and session.get("role") != "admin":
        abort(403)

    try:
        conn   = get_db()
        cursor = conn.cursor()
        # GOOD: Parameterized, and we only select what we need (no password hash)
        cursor.execute(
            "SELECT id, username, email FROM users WHERE id = ?",
            (user_id,)
        )
        user = cursor.fetchone()
        if not user:
            return "User not found", 404
        # Return only safe fields
        return {"id": user["id"], "username": user["username"], "email": user["email"]}
    except Exception as e:
        # Log the real error internally, return nothing useful to client
        logging.error("Error fetching user %s: %s", user_id, e)
        return "An error occurred", 500


# ── FIX 11: CSRF → CSRF token validation ─────────────────────────────
# Every state-changing form includes a random token stored in the user's
# session. The server rejects any request where the submitted token
# doesn't match the session token — cross-site requests can't get it.
@app.route("/transfer", methods=["GET", "POST"])
@login_required
def transfer_money():
    if request.method == "GET":
        # Generate and store CSRF token in session
        session["csrf_token"] = secrets.token_hex(32)
        return render_template_string("""
            <form method="POST">
              <input type="hidden" name="csrf_token" value="{{ token }}">
              Amount: <input name="amount"><br>
              Recipient: <input name="recipient"><br>
              <button type="submit">Transfer</button>
            </form>
        """, token=session["csrf_token"])

    # GOOD: Validate CSRF token on POST
    submitted_token = request.form.get("csrf_token", "")
    if not secrets.compare_digest(submitted_token, session.get("csrf_token", "")):
        abort(403)

    amount    = request.form.get("amount",    "")
    recipient = request.form.get("recipient", "")
    logging.info("Transfer: user=%s amount=%s to=%s", session["user"], amount, recipient)
    return f"Transfer submitted"


# ── FIX 12: Missing authentication → admin_required decorator ─────────
# The decorator checks session role before any code in the function runs.
# Unauthenticated or non-admin users get a 403 Forbidden response.
@app.route("/admin/users")
@admin_required
def admin_users():
    conn = get_db()
    cursor = conn.cursor()
    # GOOD: Only return non-sensitive columns
    cursor.execute("SELECT id, username, email, role FROM users")
    users = [dict(row) for row in cursor.fetchall()]
    return str(users)


if __name__ == "__main__":
    # GOOD: Debug off, bound only to localhost — use a proper WSGI
    # server (gunicorn, uWSGI) in real production
    app.run(debug=False, host="127.0.0.1", port=5000)
