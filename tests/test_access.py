import pytest

from tests.conftest import PASSWORD, Browser
from tprm import create_app, security
from tprm.models import AuditLog, User, db

PAGES = ["/", "/vendors/new", "/vendors/1", "/vendors/1/edit", "/alerts", "/audit-log", "/method",
         "/export/vendors.csv"]
ACTIONS = ["/vendors/new", "/vendors/1/edit", "/vendors/1/delete", "/vendors/1/check",
           "/vendors/1/questionnaire", "/alerts/1/read"]


@pytest.mark.parametrize("path", PAGES)
def test_every_page_needs_sign_in(browser, add_vendor, path):
    add_vendor()
    response = browser.get(path)
    assert response.status_code == 302 and "/login" in response.location


def test_new_routes_cannot_be_public_by_accident(app, browser):
    """Walks the real route list, so a forgotten login check fails here."""
    public = {"static", "main.login", "main.questionnaire"}
    for rule in app.url_map.iter_rules():
        if rule.endpoint in public:
            continue
        path = app.url_map.bind("localhost").build(rule.endpoint, {a: 1 for a in rule.arguments},
                                                   method="GET" if "GET" in rule.methods else "POST")
        response = browser.get(path) if "GET" in rule.methods else browser.post(path, page="/login")
        assert response.status_code == 302 and "/login" in response.location, rule


@pytest.mark.parametrize("path", ACTIONS)
def test_viewer_cannot_change_anything(signed_in, add_vendor, path):
    add_vendor()
    assert signed_in("viewer").post(path).status_code == 403


def test_viewer_can_read_but_not_export(signed_in, add_vendor):
    add_vendor()
    viewer = signed_in("viewer")
    assert viewer.get("/").status_code == viewer.get("/vendors/1").status_code == 200
    assert viewer.get("/export/vendors.csv").status_code == viewer.get("/audit-log").status_code == 403


def test_only_admin_deletes_and_reads_the_audit_log(signed_in, add_vendor):
    add_vendor()
    analyst, admin = signed_in("analyst"), signed_in("admin")
    assert analyst.post("/vendors/1/delete").status_code == analyst.get("/audit-log").status_code == 403
    assert admin.get("/audit-log").status_code == 200
    assert admin.post("/vendors/1/delete").status_code == 302


def test_there_is_no_public_sign_up(browser):
    assert browser.get("/register").status_code == 404


@pytest.mark.parametrize("path", ACTIONS + ["/logout"])
def test_every_action_rejects_a_missing_csrf_token(signed_in, add_vendor, path):
    add_vendor()
    assert signed_in("admin").client.post(path).status_code == 400


@pytest.mark.parametrize("path", [p for p in ACTIONS if not p.endswith(("new", "edit"))] + ["/logout"])
def test_actions_cannot_be_triggered_by_a_link(signed_in, add_vendor, path):
    add_vendor()
    assert signed_in("admin").get(path).status_code == 405


def test_repeated_wrong_passwords_are_blocked(browser, app):
    for _ in range(security.MAX_FAILURES_PER_ACCOUNT_AND_IP):
        assert browser.login("admin", "wrong").status_code == 401
    assert browser.login("admin").status_code == 429, "even the right password waits"
    assert browser.login("analyst").status_code == 302, "other accounts still work"


def test_guessing_many_names_from_one_address_is_blocked(browser):
    for n in range(security.MAX_FAILURES_PER_IP):
        assert browser.login(f"name{n}", "wrong").status_code == 401
    assert browser.login("admin").status_code == 429


def test_unknown_names_are_not_written_to_the_audit_log(browser, app):
    browser.login("my-secret-password", "x")
    with app.app_context():
        entry = AuditLog.query.one()
        assert entry.actor == "unknown account" and "secret" not in entry.details


def test_sign_out_ends_a_copied_session(signed_in, app):
    real = signed_in("admin")
    copied = Browser(app)
    copied.client.set_cookie("session", real.client.get_cookie("session").value)
    assert copied.get("/").status_code == 200
    real.post("/logout")
    assert copied.get("/").status_code == 302


def test_disabling_a_user_ends_their_session(signed_in, app):
    analyst = signed_in("analyst")
    app.test_cli_runner().invoke(args=["disable-user", "analyst"])
    assert analyst.get("/").status_code == 302
    assert analyst.login("analyst").status_code == 401


def test_security_headers(browser):
    headers = browser.get("/login").headers
    policy = headers["Content-Security-Policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy and "unsafe" not in policy
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "same-origin"
    assert headers["Cache-Control"] == "no-store"
    assert "HttpOnly" in headers["Set-Cookie"] and "SameSite=Lax" in headers["Set-Cookie"]


@pytest.mark.parametrize("settings", [
    {"SECRET_KEY": "", "APP_BASE_URL": "https://tprm.test"},
    {"SECRET_KEY": "short", "APP_BASE_URL": "https://tprm.test"},
    {"SECRET_KEY": "k" * 40, "APP_BASE_URL": ""},
    {"SECRET_KEY": "k" * 40, "APP_BASE_URL": "http://tprm.test"}])
def test_production_refuses_unsafe_settings(settings):
    with pytest.raises(RuntimeError):
        create_app({"PRODUCTION": True, "SQLALCHEMY_DATABASE_URI": "sqlite://", **settings})


def test_production_cookies_and_host_check(tmp_path):
    app = create_app({"PRODUCTION": True, "SECRET_KEY": "k" * 40, "APP_BASE_URL": "https://tprm.test",
                      "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'p.db'}", "PROXY_COUNT": 0})
    with app.app_context():
        db.create_all()
    client = app.test_client()
    good = client.get("/login", base_url="https://tprm.test")
    assert "Secure" in good.headers["Set-Cookie"] and good.headers["Set-Cookie"].startswith("__Host-")
    assert "Strict-Transport-Security" in good.headers
    refused = client.get("/login", base_url="https://attacker.test")
    assert refused.status_code == 400 and refused.text == "Bad request"


@pytest.mark.parametrize("password, allowed", [
    ("short1", False), ("a" * 20, False), ("my-admin-password-1", False), (PASSWORD, True),
    ("four plain words here", True)])
def test_password_rules(password, allowed):
    assert (security.password_problem(password, "admin") is None) == allowed


def test_new_password_signs_the_user_out(signed_in, app):
    analyst = signed_in("analyst")
    changed = "a different long phrase"
    result = app.test_cli_runner().invoke(args=["reset-password", "analyst"], input=f"{changed}\n{changed}\n")
    assert result.exit_code == 0
    assert analyst.get("/").status_code == 302
    assert analyst.login("analyst").status_code == 401
    assert analyst.login("analyst", changed).status_code == 302


def test_create_user_command(app):
    run = app.test_cli_runner().invoke
    assert run(args=["create-user", "Sam", "--role", "analyst"], input="too short\ntoo short\n").exit_code != 0
    assert run(args=["create-user", "Sam", "--role", "analyst"], input=f"{PASSWORD}\n{PASSWORD}\n").exit_code == 0
    assert Browser(app).login("SAM").status_code == 302
    with app.app_context():
        assert User.query.filter_by(username="sam").one().role == "analyst"
