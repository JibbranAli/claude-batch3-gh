"""ShopMart login application.

Run locally:      flask --app app run            (reads .env when python-dotenv is installed)
Run production:   gunicorn -w 4 -b 127.0.0.1:8000 "app:create_app()"

All secrets and deployment settings come from environment variables; see .env.example.
"""
import logging
import os
import sqlite3
import time
from datetime import timedelta
from functools import wraps

import click
from flask import (
    Blueprint, Flask, abort, current_app, flash, g, jsonify, redirect,
    render_template, request, session, url_for,
)
from werkzeug.exceptions import HTTPException
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

import security as sec
from security import ValidationError

log = logging.getLogger("shopmart")

# Bandit B105 false positive: this is the hash algorithm name, not a password.
PASSWORD_HASH_METHOD = "scrypt"  # nosec B105
SCHEMA_VERSION = "2"
TRUE_VALUES = {"1", "true", "yes", "on"}
SECRET_KEY_MIN_LENGTH = 32
PLACEHOLDER_PREFIX = "replace-with"
# Hash of a random value nobody knows. Used for unknown users so a login takes the
# same time whether the account exists or not (M-02).
DUMMY_PASSWORD_HASH = generate_password_hash(sec.new_token(), method=PASSWORD_HASH_METHOD)


class ConfigError(RuntimeError):
    """The app refuses to start with an unsafe or incomplete configuration."""


class DuplicateAccountError(ValidationError):
    pass


class ApiError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status, self.message = status, message


# ---------------------------------------------------------------- configuration

def env_bool(name, default=False):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    return value.strip().lower() in TRUE_VALUES


def env_int(name, default):
    value = os.environ.get(name)
    if value is None or not value.strip():
        return default
    try:
        return int(value)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer.") from exc


def settings_from_env():
    app_env = os.environ.get("APP_ENV", "production").strip().lower()
    production = app_env == "production"
    return {
        "APP_ENV": app_env,
        "SECRET_KEY": os.environ.get("SECRET_KEY"),
        "DB_PATH": os.environ.get("DB_PATH") or None,
        "ADMIN_USERNAME": os.environ.get("ADMIN_USERNAME") or None,
        "ADMIN_PASSWORD": os.environ.get("ADMIN_PASSWORD") or None,
        "ADMIN_RESET_PASSWORD": env_bool("ADMIN_RESET_PASSWORD"),
        "FLASK_DEBUG": env_bool("FLASK_DEBUG"),
        "SESSION_COOKIE_SECURE": env_bool("SESSION_COOKIE_SECURE", True),
        "FORCE_HTTPS": env_bool("FORCE_HTTPS", production),
        "SESSION_IDLE_MINUTES": env_int("SESSION_IDLE_MINUTES", 30),
        "SESSION_ABSOLUTE_HOURS": env_int("SESSION_ABSOLUTE_HOURS", 8),
        "RATE_LIMIT_ENABLED": env_bool("RATE_LIMIT_ENABLED", True),
        "LOGIN_RATE_LIMIT": env_int("LOGIN_RATE_LIMIT", 10),          # per IP per minute
        "REGISTER_RATE_LIMIT": env_int("REGISTER_RATE_LIMIT", 5),     # per IP per hour
        "LOGIN_MAX_FAILURES": env_int("LOGIN_MAX_FAILURES", 5),       # per account
        "LOGIN_LOCKOUT_MINUTES": env_int("LOGIN_LOCKOUT_MINUTES", 15),
        "LOGIN_HISTORY_RETENTION_DAYS": env_int("LOGIN_HISTORY_RETENTION_DAYS", 90),
        "TRUSTED_PROXY_HOPS": env_int("TRUSTED_PROXY_HOPS", 0),
        "EXPOSE_API_INDEX": env_bool("EXPOSE_API_INDEX", False),
        "MAX_CONTENT_LENGTH": env_int("MAX_CONTENT_LENGTH", 16 * 1024),
    }


def check_config(app):
    key = app.config.get("SECRET_KEY")
    if not key or len(key) < SECRET_KEY_MIN_LENGTH or key.startswith(PLACEHOLDER_PREFIX):
        raise ConfigError(
            f"SECRET_KEY must be set to a random value of at least {SECRET_KEY_MIN_LENGTH} "
            "characters (e.g. python -c \"import secrets; print(secrets.token_hex(32))\").")
    debug_requested = app.config["FLASK_DEBUG"] or app.debug
    if app.config["APP_ENV"] == "production" and debug_requested:
        raise ConfigError("FLASK_DEBUG must not be enabled when APP_ENV=production.")
    if bool(app.config["ADMIN_USERNAME"]) != bool(app.config["ADMIN_PASSWORD"]):
        raise ConfigError("Set both ADMIN_USERNAME and ADMIN_PASSWORD, or neither.")
    for name in ("SESSION_IDLE_MINUTES", "SESSION_ABSOLUTE_HOURS", "LOGIN_MAX_FAILURES",
                 "LOGIN_LOCKOUT_MINUTES", "LOGIN_RATE_LIMIT", "REGISTER_RATE_LIMIT",
                 "MAX_CONTENT_LENGTH", "LOGIN_HISTORY_RETENTION_DAYS"):
        if app.config[name] <= 0:
            raise ConfigError(f"{name} must be a positive integer.")


def create_app(test_config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.update(settings_from_env())
    if test_config:
        app.config.update(test_config)
    check_config(app)

    # Debug (and the interactive Werkzeug debugger) is off unless explicitly enabled
    # outside production (M-05).
    app.debug = bool(app.config["FLASK_DEBUG"]) and app.config["APP_ENV"] != "production"

    if not app.config["DB_PATH"]:
        app.config["DB_PATH"] = os.path.join(app.instance_path, "users.db")

    secure_cookie = app.config["SESSION_COOKIE_SECURE"]
    app.config.update(
        SESSION_COOKIE_SECURE=secure_cookie,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        # The __Host- prefix makes browsers reject the cookie unless it is Secure,
        # host-only and Path=/ (H-02).
        SESSION_COOKIE_NAME="__Host-shopmart_session" if secure_cookie else "shopmart_session",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=app.config["SESSION_IDLE_MINUTES"]),
        PREFERRED_URL_SCHEME="https" if app.config["FORCE_HTTPS"] else "http",
    )

    if app.config["TRUSTED_PROXY_HOPS"] > 0:  # L-06
        hops = app.config["TRUSTED_PROXY_HOPS"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=hops, x_proto=hops, x_host=hops)

    app.extensions["rate_limiter"] = sec.RateLimiter()
    app.jinja_env.globals["csrf_token"] = csrf_token
    app.register_blueprint(bp)
    register_error_handlers(app)
    register_cli(app)
    app.teardown_appcontext(close_db)

    with app.app_context():
        init_db()
    return app


# ---------------------------------------------------------------- database

def get_db():
    if "db" not in g:
        conn = sqlite3.connect(current_app.config["DB_PATH"], timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


# Each migration is a fixed SQL statement; nothing is interpolated into SQL (finding
# from app.py:73 in v1).
COLUMN_MIGRATIONS = (
    ("full_name", "ALTER TABLE users ADD COLUMN full_name TEXT"),
    ("email", "ALTER TABLE users ADD COLUMN email TEXT"),
    ("last_login", "ALTER TABLE users ADD COLUMN last_login TIMESTAMP"),
    ("login_count", "ALTER TABLE users ADD COLUMN login_count INTEGER DEFAULT 0"),
    ("is_admin", "ALTER TABLE users ADD COLUMN is_admin INTEGER NOT NULL DEFAULT 0"),
    ("disabled", "ALTER TABLE users ADD COLUMN disabled INTEGER NOT NULL DEFAULT 0"),
    ("password_changed_at", "ALTER TABLE users ADD COLUMN password_changed_at TIMESTAMP"),
)


def prepare_db_file(path):
    """Keep the database out of the code tree and readable only by the app user (L-04)."""
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    if not os.path.exists(path):
        fd = os.open(path, os.O_CREAT | os.O_WRONLY, 0o600)
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        log.warning("Could not set permissions on the database file.")


def init_db():
    """Create or migrate the schema, retire the v1 default account, bootstrap the admin."""
    cfg = current_app.config
    prepare_db_file(cfg["DB_PATH"])
    db = get_db()

    users_existed = db.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'").fetchone()
    db.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")
    cols = {r["name"] for r in db.execute("PRAGMA table_info(users)")}
    for name, statement in COLUMN_MIGRATIONS:
        if name not in cols:
            db.execute(statement)
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email)")
    try:  # L-09: usernames are unique regardless of case
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_users_username_nocase "
                   "ON users(username COLLATE NOCASE)")
    except sqlite3.IntegrityError:
        log.warning("Existing usernames differ only by case; case-insensitive unique "
                    "index not created. Resolve the duplicates and restart.")

    db.execute("""
        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            username TEXT NOT NULL,
            success INTEGER NOT NULL,
            ip_address TEXT,
            user_agent TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_login_history_user ON login_history(user_id, id)")
    db.execute("""
        CREATE TABLE IF NOT EXISTS user_sessions (
            id_hash TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            created_at REAL NOT NULL,
            last_seen REAL NOT NULL,
            ip_address TEXT,
            user_agent TEXT
        )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_user_sessions_user ON user_sessions(user_id)")
    db.execute("""
        CREATE TABLE IF NOT EXISTS auth_failures (
            key_hash TEXT NOT NULL,
            created_at REAL NOT NULL
        )""")
    db.execute("CREATE INDEX IF NOT EXISTS idx_auth_failures_key ON auth_failures(key_hash, created_at)")
    db.execute("CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)")

    version = db.execute("SELECT value FROM schema_meta WHERE key = 'version'").fetchone()
    if users_existed and version is None:
        retire_legacy_default_account(db)
    db.execute("INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('version', ?)",
               (SCHEMA_VERSION,))
    db.commit()

    bootstrap_admin_from_env(db)
    purge_old_records(db)


def retire_legacy_default_account(db):
    """v1 seeded an account with a hard-coded password that could never be changed (C-01).

    On the first start against a v1 database, that account is disabled and its password
    replaced with an unknown random one. Re-enable it with `flask set-password` or by
    provisioning it through ADMIN_USERNAME / ADMIN_PASSWORD.
    """
    row = db.execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE AND is_admin = 0",
                     ("admin",)).fetchone()
    if row:
        db.execute("UPDATE users SET password_hash = ?, disabled = 1 WHERE id = ?",
                   (hash_password(sec.new_token()), row["id"]))
        db.execute("DELETE FROM user_sessions WHERE user_id = ?", (row["id"],))
        log.warning("Disabled the legacy v1 default account; its password was [REDACTED] "
                    "and has been replaced. Use `flask set-password` to re-enable it.")


def bootstrap_admin_from_env(db):
    """Create the administrator from ADMIN_USERNAME / ADMIN_PASSWORD, if both are set."""
    cfg = current_app.config
    if not cfg["ADMIN_USERNAME"]:
        return
    try:
        username = sec.validate_username(cfg["ADMIN_USERNAME"], allow_reserved=True)
        sec.validate_password(cfg["ADMIN_PASSWORD"], username)
    except ValidationError as exc:
        raise ConfigError(f"Invalid ADMIN_USERNAME / ADMIN_PASSWORD: {exc}") from None

    existing = db.execute("SELECT id, is_admin, disabled FROM users WHERE username = ? COLLATE NOCASE",
                          (username,)).fetchone()
    if existing is None:
        create_user(username, cfg["ADMIN_PASSWORD"], full_name="Administrator",
                    allow_reserved=True, is_admin=True)
        log.info("Administrator account provisioned from environment. Remove ADMIN_PASSWORD "
                 "from the environment now that it has been applied.")
        return
    if existing["is_admin"] and not existing["disabled"] and not cfg["ADMIN_RESET_PASSWORD"]:
        return  # already provisioned; never silently overwrite a changed password
    if not existing["is_admin"] and not existing["disabled"] and not cfg["ADMIN_RESET_PASSWORD"]:
        raise ConfigError("ADMIN_USERNAME belongs to an existing non-admin account. Set "
                          "ADMIN_RESET_PASSWORD=true to take it over, or choose another name.")
    set_password(existing["id"], cfg["ADMIN_PASSWORD"], username)
    db.execute("UPDATE users SET is_admin = 1, disabled = 0 WHERE id = ?", (existing["id"],))
    db.commit()
    log.info("Administrator account password set from environment.")


def purge_old_records(db):
    """Retention for login history, lockout counters and expired sessions (L-05)."""
    cfg = current_app.config
    now = time.time()
    db.execute("DELETE FROM login_history WHERE created_at < datetime('now', ?)",
               (f"-{int(cfg['LOGIN_HISTORY_RETENTION_DAYS'])} days",))
    db.execute("DELETE FROM auth_failures WHERE created_at < ?",
               (now - cfg["LOGIN_LOCKOUT_MINUTES"] * 60,))
    db.execute("DELETE FROM user_sessions WHERE created_at < ? OR last_seen < ?",
               (now - cfg["SESSION_ABSOLUTE_HOURS"] * 3600,
                now - cfg["SESSION_IDLE_MINUTES"] * 60))
    db.commit()


# ---------------------------------------------------------------- accounts

def hash_password(password):
    return generate_password_hash(password, method=PASSWORD_HASH_METHOD)


def verify_password(stored_hash, password):
    try:
        return check_password_hash(stored_hash, password)
    except (ValueError, TypeError):
        return False


def create_user(username, password, full_name=None, email=None,
                allow_reserved=False, is_admin=False):
    """Validate and insert a user. Returns the new id or raises ValidationError."""
    username = sec.validate_username(username, allow_reserved=allow_reserved)
    sec.validate_password(password, username)
    full_name = sec.validate_optional_text(full_name, "Full name", sec.FULL_NAME_MAX)
    email = sec.validate_email(email)

    db = get_db()
    try:
        cur = db.execute(
            "INSERT INTO users (username, full_name, email, password_hash, is_admin, "
            "password_changed_at) VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)",
            (username, full_name, email, hash_password(password), int(is_admin)),
        )
        db.commit()
    except sqlite3.IntegrityError:
        db.rollback()
        # One message for both cases so the response doesn't say which one exists (M-02).
        raise DuplicateAccountError("That username or email is unavailable.") from None
    return cur.lastrowid


def set_password(user_id, password, username):
    sec.validate_password(password, username)
    db = get_db()
    db.execute("UPDATE users SET password_hash = ?, password_changed_at = CURRENT_TIMESTAMP, "
               "disabled = 0 WHERE id = ?", (hash_password(password), user_id))
    db.execute("DELETE FROM user_sessions WHERE user_id = ?", (user_id,))  # revoke everywhere
    db.commit()


def client_ip():
    return request.remote_addr or "unknown"


def account_locked(db, key_hash):
    cfg = current_app.config
    since = time.time() - cfg["LOGIN_LOCKOUT_MINUTES"] * 60
    count = db.execute("SELECT COUNT(*) FROM auth_failures WHERE key_hash = ? AND created_at >= ?",
                       (key_hash, since)).fetchone()[0]
    return count >= cfg["LOGIN_MAX_FAILURES"]


def authenticate(username, password):
    """Returns (user_row, None) on success or (None, reason) where reason is
    'invalid' or 'locked'. Takes the same time whether or not the user exists."""
    username = username.strip().lower()
    db = get_db()
    key_hash = sec.keyed_hash(current_app.config["SECRET_KEY"], username)

    if account_locked(db, key_hash):
        verify_password(DUMMY_PASSWORD_HASH, password)
        return None, "locked"

    user = db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE",
                      (username,)).fetchone()
    stored = user["password_hash"] if user else DUMMY_PASSWORD_HASH
    ok = verify_password(stored, password) and user is not None and not user["disabled"]

    if user is not None:  # L-05: only attempts against real accounts are logged by name
        db.execute(
            "INSERT INTO login_history (user_id, username, success, ip_address, user_agent) "
            "VALUES (?, ?, ?, ?, ?)",
            (user["id"], user["username"], int(ok), client_ip(),
             request.headers.get("User-Agent", "")[:300]),
        )
    if ok:
        db.execute("DELETE FROM auth_failures WHERE key_hash = ?", (key_hash,))
        db.execute("UPDATE users SET last_login = CURRENT_TIMESTAMP, "
                   "login_count = COALESCE(login_count, 0) + 1 WHERE id = ?", (user["id"],))
        if not stored.startswith(PASSWORD_HASH_METHOD + ":"):  # upgrade older hashes
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (hash_password(password), user["id"]))
    else:
        db.execute("INSERT INTO auth_failures (key_hash, created_at) VALUES (?, ?)",
                   (key_hash, time.time()))
        log.warning("Failed login attempt from %s", client_ip())
    db.commit()
    return (user, None) if ok else (None, "invalid")


# ---------------------------------------------------------------- sessions

def start_session(user):
    """Server-side session record so logout and timeouts are enforced (M-06)."""
    sid = sec.new_token()
    now = time.time()
    db = get_db()
    db.execute(
        "INSERT INTO user_sessions (id_hash, user_id, created_at, last_seen, ip_address, user_agent) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (sec.sha256_hex(sid), user["id"], now, now, client_ip(),
         request.headers.get("User-Agent", "")[:300]),
    )
    db.commit()
    session.clear()  # also prevents session fixation
    session.permanent = True
    session["sid"] = sid
    session["user_id"] = user["id"]
    session["csrf"] = sec.new_token()


def end_session():
    sid = session.get("sid")
    if isinstance(sid, str):
        db = get_db()
        db.execute("DELETE FROM user_sessions WHERE id_hash = ?", (sec.sha256_hex(sid),))
        db.commit()
    session.clear()


def load_current_user():
    g.user = None
    sid = session.get("sid")
    if not isinstance(sid, str):
        return
    cfg = current_app.config
    db = get_db()
    row = db.execute(
        "SELECT s.created_at AS s_created, s.last_seen AS s_seen, u.* FROM user_sessions s "
        "JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?",
        (sec.sha256_hex(sid),),
    ).fetchone()
    now = time.time()
    if (row is None or row["id"] != session.get("user_id") or row["disabled"]
            or now - row["s_created"] > cfg["SESSION_ABSOLUTE_HOURS"] * 3600
            or now - row["s_seen"] > cfg["SESSION_IDLE_MINUTES"] * 60):
        end_session()
        return
    if now - row["s_seen"] > 60:
        db.execute("UPDATE user_sessions SET last_seen = ? WHERE id_hash = ?",
                   (now, sec.sha256_hex(sid)))
        db.commit()
    g.user = row


# ---------------------------------------------------------------- request helpers

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = sec.new_token()
    return session["csrf"]


def check_csrf():
    """Reject unless the form token is present and matches the session token (M-01)."""
    if not sec.constant_time_equals(request.form.get("csrf"), session.get("csrf")):
        abort(400, "Invalid form token, please reload the page and try again.")


def over_rate_limit(bucket, limit, window_seconds):
    if not current_app.config["RATE_LIMIT_ENABLED"]:
        return False
    limiter = current_app.extensions["rate_limiter"]
    return not limiter.hit(f"{bucket}:{client_ip()}", limit, window_seconds)


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if g.get("user") is None:
            flash("Please log in first.", "error")
            return redirect(url_for("main.login_page"))
        return view(*args, **kwargs)
    return wrapped


def json_body(allowed_fields):
    """Strict JSON parsing for the API (L-03)."""
    if not request.is_json:
        raise ApiError(415, "Content-Type must be application/json.")
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        raise ApiError(400, "Request body must be a JSON object.")
    unknown = set(data) - set(allowed_fields)
    if unknown:
        raise ApiError(400, "Unknown field(s): " + ", ".join(sorted(map(str, unknown))[:5]))
    return data


def require_str(data, field, max_len=1024):
    value = data.get(field)
    if not isinstance(value, str) or not value.strip():
        raise ApiError(400, f"{field} is required and must be a string.")
    if len(value) > max_len:
        raise ApiError(400, f"{field} is too long.")
    return value


# ---------------------------------------------------------------- routes

bp = Blueprint("main", __name__)


@bp.before_app_request
def enforce_https_and_load_user():
    cfg = current_app.config
    if cfg["FORCE_HTTPS"] and not request.is_secure and request.endpoint != "main.health":
        return redirect(request.url.replace("http://", "https://", 1), code=308)  # H-02
    load_current_user()


@bp.after_app_request
def add_security_headers(response):
    return sec.apply_security_headers(
        response, hsts=request.is_secure or current_app.config["FORCE_HTTPS"])


@bp.route("/")
def index():
    return redirect(url_for("main.dashboard" if g.user else "main.login_page"))


@bp.route("/register", methods=["GET", "POST"])
def register_page():
    if request.method == "GET":
        return render_template("register.html", form={})
    check_csrf()
    f = request.form
    if over_rate_limit("register", current_app.config["REGISTER_RATE_LIMIT"], 3600):
        flash("Too many sign-up attempts. Please try again later.", "error")
        return render_template("register.html", form=f), 429
    if f.get("password") != f.get("confirm"):
        flash("Passwords do not match.", "error")
        return render_template("register.html", form=f), 400
    try:
        create_user(f.get("username"), f.get("password"), f.get("full_name"), f.get("email"))
    except ValidationError as exc:
        flash(str(exc), "error")
        return render_template("register.html", form=f), 400
    flash("Account created! You can log in now.", "success")
    return redirect(url_for("main.login_page"))


@bp.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "GET":
        return render_template("login.html", username="")
    check_csrf()
    username, password = request.form.get("username", ""), request.form.get("password", "")
    if over_rate_limit("login", current_app.config["LOGIN_RATE_LIMIT"], 60):
        flash("Too many login attempts. Please wait a minute and try again.", "error")
        return render_template("login.html", username=username[:64]), 429
    if not username.strip() or not password or len(username) > 64 or len(password) > sec.PASSWORD_MAX:
        flash("Invalid username or password.", "error")
        return render_template("login.html", username=username[:64]), 401
    user, reason = authenticate(username, password)
    if reason == "locked":
        flash("Too many failed attempts. Please try again later.", "error")
        return render_template("login.html", username=username[:64]), 429
    if not user:
        flash("Invalid username or password.", "error")
        return render_template("login.html", username=username[:64]), 401
    start_session(user)
    return redirect(url_for("main.dashboard"))


@bp.route("/dashboard")
@login_required
def dashboard():
    history = get_db().execute(
        "SELECT success, ip_address, created_at FROM login_history "
        "WHERE user_id = ? ORDER BY id DESC LIMIT 10",
        (g.user["id"],),
    ).fetchall()
    return render_template("dashboard.html", user=g.user, history=history)


@bp.route("/logout", methods=["POST"])
def logout():
    check_csrf()
    end_session()
    flash("You have been logged out.", "success")
    return redirect(url_for("main.login_page"))


@bp.route("/logout-all", methods=["POST"])
@login_required
def logout_all():
    check_csrf()
    db = get_db()
    db.execute("DELETE FROM user_sessions WHERE user_id = ?", (g.user["id"],))
    db.commit()
    session.clear()
    flash("You have been logged out on all devices.", "success")
    return redirect(url_for("main.login_page"))


@bp.route("/health", methods=["GET"])
def health():
    try:
        get_db().execute("SELECT 1").fetchone()
    except sqlite3.Error:
        log.exception("Health check database error")
        return jsonify({"status": "error", "database": "unavailable"}), 503  # L-01
    return jsonify({"status": "ok", "database": "connected"}), 200


@bp.route("/api/register", methods=["POST"])
def api_register():
    data = json_body({"username", "password", "full_name", "email"})
    if over_rate_limit("register", current_app.config["REGISTER_RATE_LIMIT"], 3600):
        raise ApiError(429, "Too many sign-up attempts. Please try again later.")
    username = require_str(data, "username", 64)
    password = require_str(data, "password", sec.PASSWORD_MAX + 1)
    try:
        user_id = create_user(username, password, data.get("full_name"), data.get("email"))
    except DuplicateAccountError as exc:
        raise ApiError(409, str(exc)) from None
    except ValidationError as exc:
        raise ApiError(400, str(exc)) from None
    return jsonify({"message": "User registered successfully",
                    "user": {"id": user_id, "username": sec.normalize_username(username)}}), 201


@bp.route("/api/login", methods=["POST"])
def api_login():
    data = json_body({"username", "password"})
    if over_rate_limit("login", current_app.config["LOGIN_RATE_LIMIT"], 60):
        raise ApiError(429, "Too many login attempts. Please wait a minute and try again.")
    username = require_str(data, "username", 64)
    password = require_str(data, "password", sec.PASSWORD_MAX)
    user, reason = authenticate(username, password)
    if reason == "locked":
        raise ApiError(429, "Too many failed attempts. Please try again later.")
    if not user:
        raise ApiError(401, "Invalid username or password")
    return jsonify({"message": "Login successful",
                    "user": {"id": user["id"], "username": user["username"]}}), 200


@bp.route("/api", methods=["GET"])
def api_info():
    if not current_app.config["EXPOSE_API_INDEX"]:  # L-02
        abort(404)
    return jsonify({
        "service": "ShopMart",
        "endpoints": {
            "GET /health": "Service health check",
            "POST /api/register": "JSON: username, password, [full_name], [email]",
            "POST /api/login": "JSON: username, password",
        },
    }), 200


# ---------------------------------------------------------------- errors

def wants_json():
    return request.path.startswith("/api")


def register_error_handlers(app):
    @app.errorhandler(ApiError)
    def handle_api_error(exc):
        return jsonify({"error": exc.message}), exc.status

    @app.errorhandler(HTTPException)
    def handle_http_error(exc):
        if wants_json():
            return jsonify({"error": exc.description if exc.code < 500 else "Server error"}), exc.code
        return exc

    @app.errorhandler(Exception)
    def handle_unexpected(exc):
        if isinstance(exc, HTTPException):
            return handle_http_error(exc)
        log.exception("Unhandled error")
        if wants_json():
            return jsonify({"error": "Internal server error"}), 500
        return "Internal server error", 500


# ---------------------------------------------------------------- CLI

def register_cli(app):
    @app.cli.command("init-db")
    def init_db_command():
        """Create or migrate the database schema."""
        init_db()
        click.echo("Database initialised.")

    @app.cli.command("create-admin")
    @click.argument("username")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True,
                  envvar="ADMIN_PASSWORD", help="Prompted for if not given (never echoed).")
    def create_admin_command(username, password):
        """Create an administrator account."""
        try:
            create_user(username, password, full_name="Administrator",
                        allow_reserved=True, is_admin=True)
        except ValidationError as exc:
            raise click.ClickException(str(exc)) from None
        click.echo(f"Administrator '{sec.normalize_username(username)}' created.")

    @app.cli.command("set-password")
    @click.argument("username")
    @click.option("--password", prompt=True, hide_input=True, confirmation_prompt=True,
                  help="Prompted for if not given (never echoed).")
    def set_password_command(username, password):
        """Set a user's password, re-enable the account and revoke its sessions."""
        name = sec.normalize_username(username)
        row = get_db().execute("SELECT id FROM users WHERE username = ? COLLATE NOCASE",
                               (name,)).fetchone()
        if row is None:
            raise click.ClickException("No such user.")
        try:
            set_password(row["id"], password, name)
        except ValidationError as exc:
            raise click.ClickException(str(exc)) from None
        click.echo(f"Password updated for '{name}'; existing sessions revoked.")

    @app.cli.command("purge-history")
    def purge_history_command():
        """Apply retention to login history, lockout counters and sessions."""
        purge_old_records(get_db())
        click.echo("Old records purged.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass
    application = create_app()
    # Development server only: binds to localhost by default. Use gunicorn in production.
    application.run(host=os.environ.get("HOST", "127.0.0.1"),
                    port=env_int("PORT", 5000), debug=application.debug)
