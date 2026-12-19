"""Automated security regression tests for the ShopMart login app."""
import re
import sqlite3
from pathlib import Path

import pytest
from werkzeug.security import generate_password_hash

import app as app_module
from conftest import (
    OTHER_STRONG_PASSWORD, STRONG_PASSWORD, csrf_from, db_exec, db_row, html_login,
    register, user_count,
)

ROOT = Path(__file__).resolve().parent.parent


# ================================================================ /health

def test_health_reports_db_connected(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.get_json() == {"status": "ok", "database": "connected"}


def test_health_failure_is_generic(client, monkeypatch):
    class BrokenDB:
        def execute(self, *_a):
            raise sqlite3.OperationalError("unable to open /srv/private/path/users.db")

    monkeypatch.setattr(app_module, "get_db", lambda: BrokenDB())
    r = client.get("/health")
    assert r.status_code == 503
    assert r.get_json() == {"status": "error", "database": "unavailable"}
    assert b"/srv/private" not in r.data


# ================================================================ registration

def test_register_success_stores_scrypt_hash(app, client):
    r = register(client, "Alice", email="Alice@Example.com")
    assert r.status_code == 201
    assert r.get_json()["user"]["username"] == "alice"
    row = db_row(app, "SELECT * FROM users WHERE username = 'alice'")
    assert row["password_hash"].startswith("scrypt:")
    assert STRONG_PASSWORD not in row["password_hash"]
    assert row["email"] == "alice@example.com"
    assert row["is_admin"] == 0


@pytest.mark.parametrize("body", [
    {},
    {"username": "bob"},
    {"password": STRONG_PASSWORD},
    {"username": "", "password": STRONG_PASSWORD},
    {"username": "   ", "password": STRONG_PASSWORD},
    {"username": "bob", "password": ""},
])
def test_register_missing_fields(client, body):
    r = client.post("/api/register", json=body)
    assert r.status_code == 400
    assert "error" in r.get_json()


@pytest.mark.parametrize("password,reason", [
    ("Sh0rt!pw", "characters long"),
    ("A1!" + "a" * 126, "characters long"),
    ("alllowercaseletters", "three of"),
    ("ALLUPPER12345678", "three of"),
    ("Password1234", "common"),
    ("Xx9!bobsmith-secret", "username"),
])
def test_register_rejects_weak_passwords(client, password, reason):
    r = register(client, "bobsmith", password)
    assert r.status_code == 400
    assert reason in r.get_json()["error"].lower()


def test_register_duplicate_username_is_case_insensitive(client):
    assert register(client, "carol").status_code == 201
    r = register(client, "CAROL", OTHER_STRONG_PASSWORD)
    assert r.status_code == 409
    assert r.get_json()["error"] == "That username or email is unavailable."


def test_register_duplicate_email_uses_same_generic_message(client):
    assert register(client, "dave", email="d@example.com").status_code == 201
    r = register(client, "dave2", email="D@example.com")
    assert r.status_code == 409
    assert r.get_json()["error"] == "That username or email is unavailable."


@pytest.mark.parametrize("name", ["admin", "Administrator", "root", "support", "shopmart"])
def test_register_reserved_usernames_blocked(client, name):
    r = register(client, name)
    assert r.status_code == 400


@pytest.mark.parametrize("name", ["ab", "x" * 31, "bad name", "semi;colon", "quote'"])
def test_register_invalid_usernames(client, name):
    assert register(client, name).status_code == 400


def test_register_requires_json_content_type(client):
    r = client.post("/api/register", data={"username": "erin", "password": STRONG_PASSWORD})
    assert r.status_code == 415


@pytest.mark.parametrize("body", [
    ["not", "an", "object"],
    {"username": 123, "password": STRONG_PASSWORD},
    {"username": "frank", "password": 123456789012},
    {"username": "frank", "password": STRONG_PASSWORD, "email": ["x"]},
    {"username": "frank", "password": STRONG_PASSWORD, "is_admin": True},
])
def test_register_rejects_bad_payload_types_without_500(client, body):
    r = client.post("/api/register", json=body)
    assert r.status_code == 400


def test_register_rejects_oversized_body(client):
    r = client.post("/api/register", json={"username": "gina", "password": STRONG_PASSWORD,
                                           "full_name": "x" * 20000})
    assert r.status_code == 413


def test_register_cannot_self_grant_admin_via_html(app, client):
    token = csrf_from(client, "/register")
    client.post("/register", data={"username": "henry", "password": STRONG_PASSWORD,
                                   "confirm": STRONG_PASSWORD, "is_admin": "1", "csrf": token})
    assert db_row(app, "SELECT is_admin FROM users WHERE username = 'henry'")["is_admin"] == 0


def test_html_register_requires_csrf_token(app, client):
    r = client.post("/register", data={"username": "ivan", "password": STRONG_PASSWORD,
                                       "confirm": STRONG_PASSWORD})
    assert r.status_code == 400
    assert user_count(app) == 0


def test_html_register_password_mismatch(app, client):
    token = csrf_from(client, "/register")
    r = client.post("/register", data={"username": "jane", "password": STRONG_PASSWORD,
                                       "confirm": OTHER_STRONG_PASSWORD, "csrf": token})
    assert r.status_code == 400
    assert b"Passwords do not match" in r.data
    assert user_count(app) == 0


def test_html_register_success(app, client):
    token = csrf_from(client, "/register")
    r = client.post("/register", data={"username": "kate", "password": STRONG_PASSWORD,
                                       "confirm": STRONG_PASSWORD, "csrf": token})
    assert r.status_code == 302
    assert user_count(app) == 1


# ================================================================ login

def test_api_login_valid_credentials(client):
    register(client, "leo")
    r = client.post("/api/login", json={"username": "LEO", "password": STRONG_PASSWORD})
    assert r.status_code == 200
    assert r.get_json()["user"]["username"] == "leo"


def test_api_login_invalid_password_and_unknown_user_look_identical(client):
    register(client, "mia")
    wrong = client.post("/api/login", json={"username": "mia", "password": OTHER_STRONG_PASSWORD})
    unknown = client.post("/api/login", json={"username": "nobody", "password": OTHER_STRONG_PASSWORD})
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.get_json() == unknown.get_json() == {"error": "Invalid username or password"}


def test_unknown_user_still_runs_password_hash(client, monkeypatch):
    """Constant-work login path: no fast path that reveals missing accounts (M-02)."""
    calls = []
    real = app_module.check_password_hash
    monkeypatch.setattr(app_module, "check_password_hash",
                        lambda h, p: calls.append(h) or real(h, p))
    client.post("/api/login", json={"username": "ghost", "password": STRONG_PASSWORD})
    assert calls == [app_module.DUMMY_PASSWORD_HASH]


@pytest.mark.parametrize("payload", [
    {"username": "admin' OR '1'='1", "password": "x"},
    {"username": "admin'--", "password": "x"},
    {"username": "nora", "password": "' OR '1'='1"},
    {"username": "nora' OR 1=1 --", "password": "' OR ''='"},
    {"username": "x'; DROP TABLE users; --", "password": "x"},
    {"username": "\" OR \"\"=\"", "password": "\" OR \"\"=\""},
])
def test_api_login_sql_injection_payloads_fail(app, client, payload):
    register(client, "nora")
    r = client.post("/api/login", json=payload)
    assert r.status_code == 401
    assert user_count(app) == 1  # table intact
    ok = client.post("/api/login", json={"username": "nora", "password": STRONG_PASSWORD})
    assert ok.status_code == 200


def test_html_login_sql_injection_payload_fails(client):
    register(client, "olga")
    r = html_login(client, "olga' OR '1'='1", "' OR '1'='1")
    assert r.status_code == 401
    assert client.get("/dashboard").status_code == 302


def test_api_login_requires_json_and_strings(client):
    assert client.post("/api/login", data="username=x").status_code == 415
    assert client.post("/api/login", json={"username": 1, "password": 2}).status_code == 400
    assert client.post("/api/login", json={"username": "x"}).status_code == 400


def test_account_lockout_after_repeated_failures(make_app):
    app = make_app(LOGIN_MAX_FAILURES=3)
    c = app.test_client()
    register(c, "paul")
    for _ in range(3):
        assert c.post("/api/login", json={"username": "paul", "password": "Wr0ng!pass"}).status_code == 401
    r = c.post("/api/login", json={"username": "paul", "password": STRONG_PASSWORD})
    assert r.status_code == 429  # correct password refused while locked
    # Unknown accounts lock out the same way, so lockout doesn't reveal existence.
    for _ in range(3):
        c.post("/api/login", json={"username": "phantom", "password": "Wr0ng!pass"})
    assert c.post("/api/login", json={"username": "phantom", "password": "x"}).status_code == 429


def test_lockout_expires(make_app):
    app = make_app(LOGIN_MAX_FAILURES=2)
    c = app.test_client()
    register(c, "quinn")
    for _ in range(2):
        c.post("/api/login", json={"username": "quinn", "password": "Wr0ng!pass"})
    db_exec(app, "UPDATE auth_failures SET created_at = created_at - 3600")
    assert c.post("/api/login", json={"username": "quinn", "password": STRONG_PASSWORD}).status_code == 200


def test_unknown_usernames_not_stored_verbatim(app, client):
    client.post("/api/login", json={"username": "typed-my-password-here", "password": "x"})
    assert db_row(app, "SELECT COUNT(*) AS n FROM login_history")["n"] == 0
    row = db_row(app, "SELECT key_hash FROM auth_failures")
    assert "typed-my-password-here" not in row["key_hash"]


def test_per_ip_rate_limit(make_app):
    app = make_app(RATE_LIMIT_ENABLED=True, LOGIN_RATE_LIMIT=3)
    c = app.test_client()
    codes = [c.post("/api/login", json={"username": f"u{i}", "password": "x"}).status_code
             for i in range(4)]
    assert codes == [401, 401, 401, 429]


def test_registration_rate_limit(make_app):
    app = make_app(RATE_LIMIT_ENABLED=True, REGISTER_RATE_LIMIT=2)
    c = app.test_client()
    codes = [register(c, f"user{i}").status_code for i in range(3)]
    assert codes == [201, 201, 429]


def test_disabled_account_cannot_login(app, client):
    register(client, "rita")
    db_exec(app, "UPDATE users SET disabled = 1 WHERE username = 'rita'")
    assert client.post("/api/login", json={"username": "rita", "password": STRONG_PASSWORD}).status_code == 401


# ================================================================ CSRF and sessions

def test_html_login_without_csrf_token_is_rejected(client):
    """v1 accepted a missing token when the session had none (None == None)."""
    register(client, "sam")
    r = client.post("/login", data={"username": "sam", "password": STRONG_PASSWORD})
    assert r.status_code == 400


def test_html_login_with_wrong_csrf_token_is_rejected(client):
    register(client, "sara")
    csrf_from(client, "/login")
    r = client.post("/login", data={"username": "sara", "password": STRONG_PASSWORD,
                                    "csrf": "forged"})
    assert r.status_code == 400


def test_html_login_dashboard_and_logout(client):
    register(client, "tom", full_name="Tom <script>alert(1)</script>")
    r = html_login(client, "tom", STRONG_PASSWORD)
    assert r.status_code == 302 and r.headers["Location"].endswith("/dashboard")
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert b"<script>alert(1)</script>" not in page.data  # auto-escaped
    token = csrf_from(client, "/dashboard")
    assert client.post("/logout", data={"csrf": token}).status_code == 302
    assert client.get("/dashboard").status_code == 302


def test_logout_requires_csrf(client):
    register(client, "uma")
    html_login(client, "uma", STRONG_PASSWORD)
    assert client.post("/logout", data={}).status_code == 400
    assert client.get("/dashboard").status_code == 200


def _session_cookie(app, client):
    return client.get_cookie(app.config["SESSION_COOKIE_NAME"]).value


def test_logged_out_cookie_cannot_be_replayed(app, client):
    register(client, "vera")
    html_login(client, "vera", STRONG_PASSWORD)
    stolen = _session_cookie(app, client)
    token = csrf_from(client, "/dashboard")
    client.post("/logout", data={"csrf": token})
    attacker = app.test_client()
    attacker.set_cookie(app.config["SESSION_COOKIE_NAME"], stolen)
    assert attacker.get("/dashboard").status_code == 302


def test_logout_all_revokes_other_sessions(app):
    a, b = app.test_client(), app.test_client()
    register(a, "walt")
    html_login(a, "walt", STRONG_PASSWORD)
    html_login(b, "walt", STRONG_PASSWORD)
    token = csrf_from(a, "/dashboard")
    a.post("/logout-all", data={"csrf": token})
    assert b.get("/dashboard").status_code == 302


def test_idle_session_expires(app, client):
    register(client, "xena")
    html_login(client, "xena", STRONG_PASSWORD)
    db_exec(app, "UPDATE user_sessions SET last_seen = last_seen - 7200")
    assert client.get("/dashboard").status_code == 302


def test_absolute_session_lifetime(app, client):
    register(client, "yuri")
    html_login(client, "yuri", STRONG_PASSWORD)
    db_exec(app, "UPDATE user_sessions SET created_at = created_at - 9 * 3600")
    assert client.get("/dashboard").status_code == 302


def test_password_change_revokes_sessions(app, client):
    register(client, "zoe")
    html_login(client, "zoe", STRONG_PASSWORD)
    runner = app.test_cli_runner()
    res = runner.invoke(args=["set-password", "zoe", "--password", OTHER_STRONG_PASSWORD])
    assert res.exit_code == 0, res.output
    assert client.get("/dashboard").status_code == 302


# ================================================================ admin provisioning

def test_no_default_account_is_created(app):
    assert user_count(app) == 0
    r = app.test_client().post("/api/login", json={"username": "admin", "password": "anything"})
    assert r.status_code == 401


def test_admin_provisioned_from_environment(monkeypatch, make_app):
    monkeypatch.setenv("ADMIN_USERNAME", "opsadmin")
    monkeypatch.setenv("ADMIN_PASSWORD", STRONG_PASSWORD)
    app = make_app()
    row = db_row(app, "SELECT * FROM users WHERE username = 'opsadmin'")
    assert row["is_admin"] == 1 and row["disabled"] == 0
    assert row["password_hash"].startswith("scrypt:")
    c = app.test_client()
    assert c.post("/api/login", json={"username": "opsadmin", "password": STRONG_PASSWORD}).status_code == 200
    html_login(c, "opsadmin", STRONG_PASSWORD)
    assert b"as an administrator" in c.get("/dashboard").data


def test_admin_may_use_reserved_name_when_provisioned(monkeypatch, make_app):
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", STRONG_PASSWORD)
    app = make_app()
    assert db_row(app, "SELECT is_admin FROM users WHERE username = 'admin'")["is_admin"] == 1


@pytest.mark.parametrize("password", ["short1!A", "nouppercaseornumbers", "Password1234"])
def test_weak_admin_password_refuses_to_start(monkeypatch, make_app, password):
    monkeypatch.setenv("ADMIN_USERNAME", "opsadmin")
    monkeypatch.setenv("ADMIN_PASSWORD", password)
    with pytest.raises(app_module.ConfigError):
        make_app()


@pytest.mark.parametrize("var", ["ADMIN_USERNAME", "ADMIN_PASSWORD"])
def test_partial_admin_config_refuses_to_start(monkeypatch, make_app, var):
    monkeypatch.setenv(var, "opsadmin" if var == "ADMIN_USERNAME" else STRONG_PASSWORD)
    with pytest.raises(app_module.ConfigError):
        make_app()


def test_restart_does_not_overwrite_admin_password(monkeypatch, make_app):
    monkeypatch.setenv("ADMIN_USERNAME", "opsadmin")
    monkeypatch.setenv("ADMIN_PASSWORD", STRONG_PASSWORD)
    make_app()
    monkeypatch.setenv("ADMIN_PASSWORD", OTHER_STRONG_PASSWORD)
    app = make_app()
    assert user_count(app) == 1
    c = app.test_client()
    assert c.post("/api/login", json={"username": "opsadmin", "password": STRONG_PASSWORD}).status_code == 200


def test_admin_password_reset_flag(monkeypatch, make_app):
    monkeypatch.setenv("ADMIN_USERNAME", "opsadmin")
    monkeypatch.setenv("ADMIN_PASSWORD", STRONG_PASSWORD)
    make_app()
    monkeypatch.setenv("ADMIN_PASSWORD", OTHER_STRONG_PASSWORD)
    monkeypatch.setenv("ADMIN_RESET_PASSWORD", "true")
    app = make_app()
    c = app.test_client()
    assert c.post("/api/login", json={"username": "opsadmin", "password": OTHER_STRONG_PASSWORD}).status_code == 200


def test_admin_env_cannot_silently_take_over_regular_user(monkeypatch, make_app):
    app = make_app()
    register(app.test_client(), "regular")
    monkeypatch.setenv("ADMIN_USERNAME", "regular")
    monkeypatch.setenv("ADMIN_PASSWORD", OTHER_STRONG_PASSWORD)
    with pytest.raises(app_module.ConfigError):
        make_app()


def test_create_admin_cli(app):
    runner = app.test_cli_runner()
    res = runner.invoke(args=["create-admin", "rootops", "--password", STRONG_PASSWORD])
    assert res.exit_code == 0, res.output
    assert STRONG_PASSWORD not in res.output
    assert db_row(app, "SELECT is_admin FROM users WHERE username = 'rootops'")["is_admin"] == 1


def test_create_admin_cli_rejects_weak_password(app):
    res = app.test_cli_runner().invoke(args=["create-admin", "rootops", "--password", "weak"])
    assert res.exit_code != 0
    assert user_count(app) == 0


def test_legacy_v1_default_account_is_disabled(db_path, make_app):
    """A v1 database has a seeded account whose password is public; it must be retired."""
    import os
    import secrets
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    legacy_password = secrets.token_hex(8)  # stands in for the [REDACTED] v1 default
    with sqlite3.connect(db_path) as conn:
        conn.execute("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT "
                     "UNIQUE NOT NULL, password_hash TEXT NOT NULL, created_at TIMESTAMP "
                     "DEFAULT CURRENT_TIMESTAMP, full_name TEXT)")
        conn.execute("INSERT INTO users (username, full_name, password_hash) VALUES (?, ?, ?)",
                     ("admin", "Administrator", generate_password_hash(legacy_password)))
    app = make_app()
    row = db_row(app, "SELECT * FROM users WHERE username = 'admin'")
    assert row["disabled"] == 1 and row["is_admin"] == 0
    c = app.test_client()
    assert c.post("/api/login", json={"username": "admin", "password": legacy_password}).status_code == 401
    # A second start doesn't touch it again, and set-password re-enables it.
    app = make_app()
    res = app.test_cli_runner().invoke(args=["set-password", "admin", "--password", STRONG_PASSWORD])
    assert res.exit_code == 0, res.output
    assert c.post("/api/login", json={"username": "admin", "password": STRONG_PASSWORD}).status_code == 200


# ================================================================ configuration

def test_missing_secret_key_refuses_to_start(make_app):
    with pytest.raises(app_module.ConfigError):
        make_app(SECRET_KEY=None)


@pytest.mark.parametrize("key", ["short", "replace-with-a-random-64-character-hex-string-xxxxxxxxxx"])
def test_weak_or_placeholder_secret_key_refuses_to_start(make_app, key):
    with pytest.raises(app_module.ConfigError):
        make_app(SECRET_KEY=key)


def test_secret_key_read_from_environment(monkeypatch, db_path):
    monkeypatch.setenv("SECRET_KEY", "k" * 40)
    monkeypatch.setenv("DB_PATH", db_path)
    app = app_module.create_app({"TESTING": True})
    assert app.config["SECRET_KEY"] == "k" * 40
    assert app.config["DB_PATH"] == db_path


def test_debug_is_off_by_default(app):
    assert app.debug is False


def test_debug_only_with_explicit_flag(monkeypatch, make_app):
    monkeypatch.setenv("FLASK_DEBUG", "true")
    assert make_app().debug is True


def test_debug_refused_in_production(monkeypatch, make_app):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("FLASK_DEBUG", "true")
    with pytest.raises(app_module.ConfigError):
        make_app()


def test_production_defaults_are_secure(monkeypatch, db_path):
    monkeypatch.setenv("APP_ENV", "production")
    app = app_module.create_app({"TESTING": True, "SECRET_KEY": "s" * 64, "DB_PATH": db_path})
    assert app.config["SESSION_COOKIE_SECURE"] is True
    assert app.config["FORCE_HTTPS"] is True
    assert app.config["SESSION_COOKIE_NAME"].startswith("__Host-")
    c = app.test_client()
    r = c.get("http://localhost/login")
    assert r.status_code == 308 and r.headers["Location"].startswith("https://")
    assert c.get("http://localhost/health").status_code == 200  # LB health checks over HTTP
    r = c.get("https://localhost/login")
    assert r.status_code == 200
    cookie = r.headers["Set-Cookie"]
    for flag in ("Secure", "HttpOnly", "SameSite=Lax"):
        assert flag in cookie
    assert "Strict-Transport-Security" in r.headers


def test_security_headers_present(client):
    r = client.get("/login")
    csp = r.headers["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in csp and "unsafe-inline" not in csp
    assert r.headers["X-Frame-Options"] == "DENY"
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_api_index_hidden_by_default(client, make_app):
    assert client.get("/api").status_code == 404
    assert make_app(EXPOSE_API_INDEX=True).test_client().get("/api").status_code == 200


def test_db_file_is_private(app):
    import os
    import stat
    mode = stat.S_IMODE(os.stat(app.config["DB_PATH"]).st_mode)
    assert mode == 0o600


def test_proxy_fix_uses_forwarded_ip(make_app):
    app = make_app(TRUSTED_PROXY_HOPS=1)
    c = app.test_client()
    register(c, "amy")
    c.post("/api/login", json={"username": "amy", "password": STRONG_PASSWORD},
           headers={"X-Forwarded-For": "203.0.113.7"})
    assert db_row(app, "SELECT ip_address FROM login_history")["ip_address"] == "203.0.113.7"


def test_unexpected_errors_do_not_leak(app, client, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("internal detail /srv/secret")
    monkeypatch.setattr(app_module, "authenticate", boom)
    r = client.post("/api/login", json={"username": "x", "password": "y"})
    assert r.status_code == 500
    assert r.get_json() == {"error": "Internal server error"}


# ================================================================ static source checks

SOURCES = [ROOT / "app.py", ROOT / "security.py"]


def test_no_string_built_sql():
    """Every SQL statement is a literal with ? placeholders: no f-strings, % or .format."""
    pattern = re.compile(r"""execute\(\s*(f["']|["'][^"']*["']\s*(%|\.format))""")
    for path in SOURCES:
        assert not pattern.search(path.read_text()), path


def test_no_hardcoded_passwords_in_source():
    """generate_password_hash is never called with a string literal."""
    pattern = re.compile(r"""generate_password_hash\(\s*["']""")
    for path in SOURCES:
        assert not pattern.search(path.read_text()), path


def test_no_secret_key_file_fallback():
    assert ".secret_key" not in (ROOT / "app.py").read_text()
