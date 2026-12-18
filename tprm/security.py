"""Sign-in limits, roles, response headers, input checks and the audit trail."""

from __future__ import annotations

import ipaddress
import re
from datetime import timedelta
from functools import wraps
from urllib.parse import urlsplit

from flask import abort, request
from flask_login import current_user, login_required

from .models import AuditLog, FailedLogin, db, utcnow

# NIST SP 800-63B-4 asks for at least 15 characters when a password is the only
# factor, and advises against forced mixtures of letters, digits and symbols.
PASSWORD_MIN, PASSWORD_MAX = 15, 128

LOGIN_WINDOW = timedelta(minutes=15)
MAX_FAILURES_PER_ACCOUNT_AND_IP = 5
MAX_FAILURES_PER_IP = 20

_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_EMAIL = re.compile(r"[^@\s<>\"',;:]{1,64}@([^@\s]+)")


def role_required(*roles: str):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in roles:
                abort(403)
            return view(*args, **kwargs)
        return wrapped
    return decorator


def audit(action: str, vendor=None, details: str = "", actor: str | None = None) -> None:
    """Add an entry to the current transaction, so it is saved with the change or not at all."""
    if actor is None:
        actor = current_user.username if current_user and current_user.is_authenticated else "system"
    db.session.add(AuditLog(actor=actor, action=action, details=details[:500],
                            vendor_name=vendor.name if vendor else ""))


def login_blocked(username: str, ip: str) -> bool:
    recent = FailedLogin.query.filter(FailedLogin.ip == ip,
                                      FailedLogin.created_at > utcnow() - LOGIN_WINDOW)
    return (recent.count() >= MAX_FAILURES_PER_IP
            or recent.filter_by(username=username).count() >= MAX_FAILURES_PER_ACCOUNT_AND_IP)


def record_failed_login(username: str, ip: str) -> None:
    FailedLogin.query.filter(FailedLogin.created_at < utcnow() - timedelta(days=1)).delete()
    db.session.add(FailedLogin(username=username[:80], ip=ip[:45]))


def password_problem(password: str, username: str) -> str | None:
    if not PASSWORD_MIN <= len(password) <= PASSWORD_MAX:
        return f"Use {PASSWORD_MIN} to {PASSWORD_MAX} characters. A few unrelated words work well."
    if username.lower() in password.lower():
        return "Do not put the username in the password."
    if len(set(password.lower())) < 6:
        return "That password repeats too few characters."
    return None


def clean_domain(value: str) -> str | None:
    """Return a plain host name, or None. The result is placed in a VirusTotal URL."""
    value = (value or "").strip()
    try:
        host = urlsplit(value if "://" in value else f"//{value}").hostname or ""
        host = host.rstrip(".").encode("idna").decode().lower()
    except (ValueError, UnicodeError):
        return None
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        pass
    labels = host.split(".")
    if len(host) > 253 or len(labels) < 2 or not all(_LABEL.fullmatch(x) for x in labels):
        return None
    return None if labels[-1].isdigit() else host


def clean_email(value: str) -> str | None:
    value = (value or "").strip()
    match = _EMAIL.fullmatch(value)
    return value if match and len(value) <= 254 and clean_domain(match[1]) == match[1].lower() else None


def csv_safe(value):
    """Stop spreadsheet programs from running a cell as a formula."""
    if isinstance(value, str) and value.lstrip(" ")[:1] in ("=", "+", "-", "@", "\t", "\r", "\n"):
        return "'" + value
    return value


def add_headers(response, production: bool):
    response.headers["Content-Security-Policy"] = (
        "default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self'; "
        "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    # "same-origin" keeps secret questionnaire links out of other sites' logs.
    response.headers["Referrer-Policy"] = "same-origin"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    if request.endpoint != "static":
        response.headers["Cache-Control"] = "no-store"
    if production:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response
