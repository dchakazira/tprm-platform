"""Every test gets its own empty database. No test uses the internet."""

import re

import pytest
import requests
from werkzeug.security import generate_password_hash

from tprm import create_app
from tprm.models import Questionnaire, User, Vendor, db

PASSWORD = "correct horse battery"
QUICK_HASH = generate_password_hash(PASSWORD, "pbkdf2:sha256:1")  # keeps the tests fast


@pytest.fixture(autouse=True)
def no_internet(monkeypatch):
    def blocked(*_args, **_kwargs):
        raise AssertionError("A test tried to use the internet")
    monkeypatch.setattr(requests.Session, "request", blocked)


@pytest.fixture
def app(tmp_path):
    app = create_app({
        "TESTING": True, "PRODUCTION": False, "SECRET_KEY": "test-only", "APP_BASE_URL": "https://tprm.test",
        "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'test.db'}", "PROXY_COUNT": 0,
        "VIRUSTOTAL_API_KEY": "", "SENDGRID_API_KEY": "", "SENDGRID_FROM_EMAIL": "",
    })
    with app.app_context():
        db.create_all()
        for role in ("admin", "analyst", "viewer"):
            db.session.add(User(username=role, role=role, password_hash=QUICK_HASH))
        db.session.commit()
    return app


class Browser:
    """A test client that sends the CSRF token, as a real browser would."""

    def __init__(self, app):
        self.client = app.test_client()

    def get(self, path):
        return self.client.get(path)

    def post(self, path, page=None, **data):
        found = re.search(r'name="csrf_token" value="([^"]+)"', self.get(page or "/method").text)
        return self.client.post(path, data={**data, "csrf_token": found[1] if found else ""})

    def login(self, username, password=PASSWORD):
        return self.post("/login", page="/login", username=username, password=password)


@pytest.fixture
def browser(app):
    return Browser(app)


@pytest.fixture
def signed_in(app):
    def make(role):
        browser = Browser(app)
        assert browser.login(role).status_code == 302
        return browser
    return make


@pytest.fixture
def add_vendor(app):
    def make(**values):
        with app.app_context():
            vendor = Vendor(**{"name": "Acme", "domain": "acme-vendor.com", "email": "a@acme-vendor.com", **values})
            db.session.add(vendor)
            db.session.commit()
            return vendor.id
    return make


@pytest.fixture
def send_link(app):
    def make(vendor_id):
        with app.app_context():
            _, token = Questionnaire.issue(db.session.get(Vendor, vendor_id))
            db.session.commit()
            return f"/q/{token}"
    return make


BEST = {"certification": "current", "encryption": "both", "breaches": "none",
        "access": "full", "incident": "tested", "backup": "tested"}
