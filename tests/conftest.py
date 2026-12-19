import secrets

import pytest

import app as app_module

ENV_VARS = (
    "APP_ENV", "SECRET_KEY", "DB_PATH", "ADMIN_USERNAME", "ADMIN_PASSWORD",
    "ADMIN_RESET_PASSWORD", "FLASK_DEBUG", "SESSION_COOKIE_SECURE", "FORCE_HTTPS",
    "RATE_LIMIT_ENABLED", "EXPOSE_API_INDEX", "TRUSTED_PROXY_HOPS",
)

# Test-only credentials, generated per run so no fixed password lives in the repo.
STRONG_PASSWORD = "Aa1!" + secrets.token_urlsafe(12)
OTHER_STRONG_PASSWORD = "Bb2@" + secrets.token_urlsafe(12)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    """Tests never inherit secrets or settings from the developer's shell."""
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("APP_ENV", "development")


@pytest.fixture
def db_path(tmp_path):
    return str(tmp_path / "data" / "users.db")


@pytest.fixture
def make_app(db_path):
    def factory(**overrides):
        config = {
            "TESTING": True,
            "SECRET_KEY": secrets.token_hex(32),
            "DB_PATH": db_path,
            "SESSION_COOKIE_SECURE": False,
            "FORCE_HTTPS": False,
            "RATE_LIMIT_ENABLED": False,
        }
        config.update(overrides)
        return app_module.create_app(config)
    return factory


@pytest.fixture
def app(make_app):
    return make_app()


@pytest.fixture
def client(app):
    return app.test_client()


def register(client, username="alice", password=None, **extra):
    body = {"username": username, "password": password or STRONG_PASSWORD, **extra}
    return client.post("/api/register", json=body)


def csrf_from(client, path):
    """Load a page so the session gets a CSRF token, then return that token."""
    client.get(path)
    with client.session_transaction() as sess:
        return sess["csrf"]


def html_login(client, username, password):
    token = csrf_from(client, "/login")
    return client.post("/login", data={"username": username, "password": password,
                                       "csrf": token})


def user_count(app):
    import sqlite3
    with sqlite3.connect(app.config["DB_PATH"]) as conn:
        return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]


def db_row(app, sql, params=()):
    import sqlite3
    conn = sqlite3.connect(app.config["DB_PATH"])
    conn.row_factory = sqlite3.Row
    try:
        return conn.execute(sql, params).fetchone()
    finally:
        conn.close()


def db_exec(app, sql, params=()):
    import sqlite3
    with sqlite3.connect(app.config["DB_PATH"]) as conn:
        conn.execute(sql, params)


