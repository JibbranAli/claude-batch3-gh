"""Security helpers for the ShopMart login app: validation, rate limiting, headers."""
import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque

# ---------------------------------------------------------------- validation

USERNAME_RE = re.compile(r"^[a-z0-9_.-]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
FULL_NAME_MAX = 100
EMAIL_MAX = 254
PASSWORD_MIN = 12
PASSWORD_MAX = 128

# Names nobody can claim through public registration (L-09). Administrators are
# provisioned out of band (CLI / env) and may still use one of these.
RESERVED_USERNAMES = frozenset({
    "admin", "administrator", "root", "superuser", "support", "help", "security",
    "system", "sysadmin", "staff", "moderator", "owner", "shopmart", "api", "null",
})

# A small built-in blocklist of very common passwords (M-03). For production,
# extend this with a breached-password list (e.g. the HIBP range API).
COMMON_PASSWORDS = frozenset({
    "password1234", "password12345", "password123!", "passw0rd1234", "qwerty123456",
    "qwertyuiop12", "123456789012", "111111111111", "iloveyou1234", "letmein12345",
    "welcome12345", "changeme1234", "administrator", "abc123456789", "1q2w3e4r5t6y",
    "p@ssw0rd1234", "welcome@1234", "admin@123456", "password@123",
})


class ValidationError(ValueError):
    """Raised with a message that is safe to show to the client."""


def normalize_username(value):
    if not isinstance(value, str):
        raise ValidationError("Username must be a string.")
    return value.strip().lower()


def validate_username(username, allow_reserved=False):
    username = normalize_username(username)
    if not USERNAME_RE.match(username):
        raise ValidationError(
            "Username must be 3-30 characters: lowercase letters, numbers, _ . -")
    if not allow_reserved and username in RESERVED_USERNAMES:
        raise ValidationError("That username can't be used. Please choose another.")
    return username


def validate_password(password, username=None):
    """Length 12-128, at least 3 of 4 character classes, not common, not the username."""
    if not isinstance(password, str):
        raise ValidationError("Password must be a string.")
    if len(password) < PASSWORD_MIN or len(password) > PASSWORD_MAX:
        raise ValidationError(
            f"Password must be {PASSWORD_MIN}-{PASSWORD_MAX} characters long.")
    classes = sum([
        any(c.islower() for c in password),
        any(c.isupper() for c in password),
        any(c.isdigit() for c in password),
        any(not c.isalnum() for c in password),
    ])
    if classes < 3:
        raise ValidationError(
            "Password must contain at least three of: lowercase letters, uppercase "
            "letters, numbers, symbols.")
    lowered = password.lower()
    if lowered in COMMON_PASSWORDS:
        raise ValidationError("That password is too common. Please choose another.")
    if username and len(username) >= 3 and username.lower() in lowered:
        raise ValidationError("Password must not contain your username.")
    return password


def validate_optional_text(value, field, max_len):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValidationError(f"{field} must be a string.")
    value = value.strip()
    if len(value) > max_len:
        raise ValidationError(f"{field} must be at most {max_len} characters.")
    if any(ord(c) < 32 for c in value):
        raise ValidationError(f"{field} contains invalid characters.")
    return value or None


def validate_email(value):
    value = validate_optional_text(value, "Email", EMAIL_MAX)
    if value is None:
        return None
    value = value.lower()
    if not EMAIL_RE.match(value):
        raise ValidationError("Please enter a valid email address.")
    return value


# ---------------------------------------------------------------- tokens

def constant_time_equals(a, b):
    """True only if both are non-empty strings and equal (M-01)."""
    if not isinstance(a, str) or not isinstance(b, str) or not a or not b:
        return False
    return hmac.compare_digest(a.encode(), b.encode())


def new_token(nbytes=32):
    return secrets.token_urlsafe(nbytes)


def sha256_hex(value):
    return hashlib.sha256(value.encode()).hexdigest()


def keyed_hash(secret_key, value):
    """HMAC so stored identifiers (e.g. unknown usernames) are not kept verbatim (L-05)."""
    return hmac.new(secret_key.encode(), value.encode(), hashlib.sha256).hexdigest()


# ---------------------------------------------------------------- rate limiting

class RateLimiter:
    """Thread-safe in-memory sliding-window limiter (H-01, M-07).

    It is per process: with several gunicorn workers each worker counts on its own,
    so put a shared limiter (e.g. Redis or the reverse proxy) in front for
    multi-instance deployments. The per-account lockout in app.py is stored in the
    database and is shared across workers.
    """

    def __init__(self):
        self._hits = defaultdict(deque)
        self._lock = threading.Lock()

    def hit(self, key, limit, window_seconds):
        """Record one hit; return True if allowed, False if over the limit."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[key]
            while q and now - q[0] >= window_seconds:
                q.popleft()
            if len(q) >= limit:
                return False
            q.append(now)
            if len(self._hits) > 100_000:  # bound memory under key floods
                self._hits = defaultdict(deque, {k: v for k, v in self._hits.items() if v})
            return True

    def reset(self):
        with self._lock:
            self._hits.clear()


# ---------------------------------------------------------------- headers

CSP = ("default-src 'self'; style-src 'self'; script-src 'none'; img-src 'self'; "
       "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


def apply_security_headers(response, hsts):
    """Add browser security headers to every response (M-04, H-02)."""
    h = response.headers
    h.setdefault("Content-Security-Policy", CSP)
    h.setdefault("X-Frame-Options", "DENY")
    h.setdefault("X-Content-Type-Options", "nosniff")
    h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    h.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    h.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    if hsts:
        h.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
    return response
