import os
import re
import secrets
import sqlite3
from functools import wraps

from flask import (
    Flask, request, jsonify, render_template, redirect, url_for,
    session, flash, abort,
)
from werkzeug.security import generate_password_hash, check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "users.db")
SECRET_FILE = os.path.join(BASE_DIR, ".secret_key")

app = Flask(__name__)


def load_secret_key():
    """Use SECRET_KEY env var, else a random key persisted to disk so sessions survive restarts."""
    if os.environ.get("SECRET_KEY"):
        return os.environ["SECRET_KEY"]
    if os.path.exists(SECRET_FILE):
        with open(SECRET_FILE) as f:
            return f.read().strip()
    key = secrets.token_hex(32)
    with open(SECRET_FILE, "w") as f:
        f.write(key)
    os.chmod(SECRET_FILE, 0o600)
    return key


app.config.update(
    SECRET_KEY=load_secret_key(),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
)

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


# ---------------------------------------------------------------- database

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        # Add newer columns to an existing table if they are missing
        cols = {r["name"] for r in conn.execute("PRAGMA table_info(users)")}
        for name, ddl in [
            ("full_name", "TEXT"),
            ("email", "TEXT"),
            ("last_login", "TIMESTAMP"),
            ("login_count", "INTEGER DEFAULT 0"),
        ]:
            if name not in cols:
                conn.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)")

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS login_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER,
                username TEXT NOT NULL,
                success INTEGER NOT NULL,
                ip_address TEXT,
                user_agent TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Seed a default user if it doesn't exist
        if not conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone():
            conn.execute(
                "INSERT INTO users (username, full_name, password_hash) VALUES (?, ?, ?)",
                ("admin", "Administrator", generate_password_hash("admin123")),
            )
        conn.commit()


def create_user(username, password, full_name=None, email=None):
    """Returns (user_id, error_message)."""
    username = (username or "").strip()
    full_name = (full_name or "").strip() or None
    email = (email or "").strip().lower() or None

    if not username or not password:
        return None, "Username and password are required."
    if not USERNAME_RE.match(username):
        return None, "Username must be 3-30 characters: letters, numbers, _ . -"
    if len(password) < 6:
        return None, "Password must be at least 6 characters."
    if email and not EMAIL_RE.match(email):
        return None, "Please enter a valid email address."

    try:
        with get_db() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, full_name, email, password_hash) VALUES (?, ?, ?, ?)",
                (username, full_name, email, generate_password_hash(password)),
            )
            conn.commit()
            return cur.lastrowid, None
    except sqlite3.IntegrityError as e:
        if "email" in str(e):
            return None, "That email is already registered."
        return None, "That username is already taken."


def authenticate(username, password):
    """Checks credentials, records the attempt, returns the user row or None."""
    username = (username or "").strip()
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
        ok = bool(user and check_password_hash(user["password_hash"], password or ""))
        conn.execute(
            "INSERT INTO login_history (user_id, username, success, ip_address, user_agent) "
            "VALUES (?, ?, ?, ?, ?)",
            (user["id"] if user else None, username, int(ok),
             request.remote_addr, request.headers.get("User-Agent", "")[:300]),
        )
        if ok:
            conn.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP, "
                "login_count = COALESCE(login_count, 0) + 1 WHERE id = ?",
                (user["id"],),
            )
        conn.commit()
    return user if ok else None


# ---------------------------------------------------------------- helpers

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


app.jinja_env.globals["csrf_token"] = csrf_token


def check_csrf():
    if request.form.get("csrf") != session.get("csrf"):
        abort(400, "Invalid form token, please reload the page and try again.")


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if "user_id" not in session:
            flash("Please log in first.", "error")
            return redirect(url_for("login_page"))
        return view(*args, **kwargs)
    return wrapped


# ---------------------------------------------------------------- HTML pages

@app.route("/")
def index():
    return redirect(url_for("dashboard" if "user_id" in session else "login_page"))


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "POST":
        check_csrf()
        f = request.form
        if f.get("password") != f.get("confirm"):
            flash("Passwords do not match.", "error")
            return render_template("register.html", form=f)
        user_id, err = create_user(f.get("username"), f.get("password"),
                                   f.get("full_name"), f.get("email"))
        if err:
            flash(err, "error")
            return render_template("register.html", form=f)
        flash("Account created! You can log in now.", "success")
        return redirect(url_for("login_page"))
    return render_template("register.html", form={})


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        check_csrf()
        user = authenticate(request.form.get("username"), request.form.get("password"))
        if not user:
            flash("Invalid username or password.", "error")
            return render_template("login.html", username=request.form.get("username", ""))
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return redirect(url_for("dashboard"))
    return render_template("login.html", username="")


@app.route("/dashboard")
@login_required
def dashboard():
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (session["user_id"],)).fetchone()
        if not user:
            session.clear()
            return redirect(url_for("login_page"))
        history = conn.execute(
            "SELECT success, ip_address, created_at FROM login_history "
            "WHERE user_id = ? ORDER BY id DESC LIMIT 10",
            (user["id"],),
        ).fetchall()
    return render_template("dashboard.html", user=user, history=history)


@app.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    session.clear()
    flash("You have been logged out.", "success")
    return redirect(url_for("login_page"))


# ---------------------------------------------------------------- JSON API

@app.route("/health", methods=["GET"])
def health():
    try:
        with get_db() as conn:
            conn.execute("SELECT 1").fetchone()
        return jsonify({"status": "ok", "database": "connected"}), 200
    except sqlite3.Error as e:
        return jsonify({"status": "error", "database": str(e)}), 500


@app.route("/api/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    user_id, err = create_user(data.get("username"), data.get("password"),
                               data.get("full_name"), data.get("email"))
    if err:
        code = 409 if "already" in err else 400
        return jsonify({"error": err}), code
    return jsonify({"message": "User registered successfully",
                    "user": {"id": user_id, "username": data["username"].strip()}}), 201


@app.route("/api/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    if not data.get("username") or not data.get("password"):
        return jsonify({"error": "username and password are required"}), 400
    user = authenticate(data["username"], data["password"])
    if not user:
        return jsonify({"error": "Invalid username or password"}), 401
    return jsonify({"message": "Login successful",
                    "user": {"id": user["id"], "username": user["username"]}}), 200


@app.route("/api", methods=["GET"])
def api_info():
    return jsonify({
        "service": "Simple Flask Login App",
        "endpoints": {
            "GET /login, /register, /dashboard": "HTML pages",
            "GET /health": "Service and SQLite database health check",
            "POST /api/register": "JSON: username, password, [full_name], [email]",
            "POST /api/login": "JSON: username, password",
        },
    }), 200


init_db()

if __name__ == "__main__":
    # Debug mode exposes an interactive code console; only enable it locally with FLASK_DEBUG=1
    app.run(host="0.0.0.0", port=5000, debug=os.environ.get("FLASK_DEBUG") == "1")
