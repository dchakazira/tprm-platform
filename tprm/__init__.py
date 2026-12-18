"""Third-party risk management platform."""

from __future__ import annotations

import os
import secrets
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from flask import Flask, render_template
from flask_login import LoginManager
from flask_wtf import CSRFProtect
from flask_wtf.csrf import CSRFError
from werkzeug.exceptions import HTTPException, SecurityError
from werkzeug.middleware.proxy_fix import ProxyFix

from .models import User, db
from .security import add_headers

ROOT = Path(__file__).resolve().parent.parent


def create_app(overrides: dict | None = None) -> Flask:
    if overrides is None:
        load_dotenv(ROOT / ".env")
    app = Flask(__name__, instance_path=str(ROOT / "instance"))
    env = os.environ.get
    app.config.update(
        PRODUCTION=env("TPRM_ENV", "development").lower() == "production",
        SECRET_KEY=env("FLASK_SECRET_KEY", ""),
        APP_BASE_URL=env("APP_BASE_URL", "").strip().rstrip("/"),
        SQLALCHEMY_DATABASE_URI=env("DATABASE_URL") or f"sqlite:///{ROOT / 'instance' / 'tprm.db'}",
        VIRUSTOTAL_API_KEY=env("VIRUSTOTAL_API_KEY", "").strip(),
        SENDGRID_API_KEY=env("SENDGRID_API_KEY", "").strip(),
        SENDGRID_FROM_EMAIL=env("SENDGRID_FROM_EMAIL", "").strip(),
        PROXY_COUNT=int(env("TPRM_PROXY_COUNT", "0")),
        MAX_CONTENT_LENGTH=64 * 1024,
        PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        WTF_CSRF_TIME_LIMIT=None,  # the token lasts as long as the session
    )
    app.config.update(overrides or {})
    _check_config(app)
    Path(app.instance_path).mkdir(exist_ok=True)

    db.init_app(app)
    CSRFProtect(app)
    logins = LoginManager(app)
    logins.login_view = "main.login"
    logins.login_message = None
    logins.session_protection = "strong"

    @logins.user_loader
    def load_user(value: str):
        user_id, _, version = value.partition(":")
        user = db.session.get(User, int(user_id)) if user_id.isdigit() else None
        return user if user and user.enabled and str(user.session_version) == version else None

    from .cli import register_commands
    from .views import bp
    app.register_blueprint(bp)
    register_commands(app)

    app.after_request(lambda response: add_headers(response, app.config["PRODUCTION"]))

    @app.errorhandler(CSRFError)
    def csrf_error(_error):
        return render_template("error.html", code=400, message=(
            "This form has expired. Go back, reload the page and try again.")), 400

    @app.errorhandler(SecurityError)
    def wrong_host(_error):
        # No links can be built for a host we do not trust, so this page is plain text.
        return "Bad request", 400, {"Content-Type": "text/plain"}

    @app.errorhandler(HTTPException)
    def http_error(error):
        return render_template("error.html", code=error.code, message=ERRORS.get(error.code, error.name)), error.code

    if app.config["PROXY_COUNT"]:
        n = app.config["PROXY_COUNT"]
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=n, x_proto=n)
    return app


ERRORS = {
    403: "Your role does not allow this.",
    404: "This page does not exist.",
    405: "That action is not available this way.",
    413: "That is too much text. Shorten it and try again.",
    429: "Too many failed sign-ins. Wait 15 minutes and try again.",
    500: "Something went wrong here. Nothing was saved.",
}


def _check_config(app: Flask) -> None:
    """Refuse to start a production site with unsafe settings."""
    config = app.config
    if not config["PRODUCTION"]:
        if not config["SECRET_KEY"]:
            config["SECRET_KEY"] = secrets.token_hex(32)
            app.logger.warning("FLASK_SECRET_KEY is not set. Everyone is signed out when the app restarts.")
        return
    url = urlsplit(config["APP_BASE_URL"])
    if len(config["SECRET_KEY"]) < 32:
        raise RuntimeError("Set FLASK_SECRET_KEY to at least 32 random characters.")
    if url.scheme != "https" or not url.hostname:
        raise RuntimeError("Set APP_BASE_URL to the public https:// address.")
    config["SESSION_COOKIE_SECURE"] = True
    config["SESSION_COOKIE_NAME"] = "__Host-session"
    config["TRUSTED_HOSTS"] = [url.hostname]
