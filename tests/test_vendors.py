import csv
from datetime import date, timedelta
from io import StringIO

import pytest

from tests.conftest import BEST, Browser
from tprm import create_app
from tprm.models import AuditLog, Questionnaire, Vendor, db, utcnow
from tprm.security import clean_domain, clean_email, csv_safe

FORM = {"name": "Acme", "domain": "https://WWW.Acme-Vendor.com/about", "email": "a@acme-vendor.com",
        "category": "Cloud", "criticality": "High", "data_sensitivity": "High", "status": "Active",
        "personal_data": "yes", "regulations": "GDPR", "next_review": "2030-01-31"}
SCRIPT = "<script>alert(1)</script>"


def test_add_and_edit_a_vendor(signed_in, app):
    analyst = signed_in("analyst")
    assert analyst.post("/vendors/new", **FORM).status_code == 302
    assert analyst.post("/vendors/1/edit", **{**FORM, "criticality": "Low"}).status_code == 302
    with app.app_context():
        vendor = db.session.get(Vendor, 1)
        assert (vendor.domain, vendor.next_review, vendor.inherent) == ("www.acme-vendor.com", date(2030, 1, 31), 60)
        assert AuditLog.query.filter_by(action="vendor_edited").one().details == "criticality: High > Low"


@pytest.mark.parametrize("field, value", [
    ("name", " "), ("name", "x" * 101), ("domain", "not a domain"), ("email", "nobody"), ("category", "Other<"),
    ("criticality", "Extreme"), ("status", ""), ("next_review", "31/01/2030"), ("regulations", "x" * 101)])
def test_bad_input_is_rejected_and_kept_on_screen(signed_in, app, field, value):
    response = signed_in("analyst").post("/vendors/new", **{**FORM, field: value})
    assert response.status_code == 400 and 'role="alert"' in response.text
    with app.app_context():
        assert Vendor.query.count() == 0


@pytest.mark.parametrize("value, expected", [
    ("Example.com", "example.com"), ("https://a.b.co.zw/x?y=1", "a.b.co.zw"), ("bücher.de", "xn--bcher-kva.de"),
    ("user@evil.com", "evil.com"), ("127.0.0.1", None), ("[::1]", None), ("localhost", None), ("", None),
    ("a..com", None), ("-a.com", None), ("a b.com", None), ("a%2f..com", None), ("a" * 64 + ".com", None)])
def test_clean_domain(value, expected):
    assert clean_domain(value) == expected


@pytest.mark.parametrize("value", ["a@b.com\nBcc: x@y.com", "a@b.com,c@d.com", "a b@c.com", "@b.com", "a@b"])
def test_clean_email_rejects_tricks(value):
    assert clean_email(value) is None


def test_deleting_a_vendor_with_history_works(signed_in, app, add_vendor, send_link, browser):
    """The first version crashed here with an IntegrityError."""
    link = send_link(add_vendor())
    browser.post(link, page=link, **BEST)
    assert signed_in("admin").post("/vendors/1/delete").status_code == 302
    with app.app_context():
        assert Vendor.query.count() == Questionnaire.query.count() == 0
        assert AuditLog.query.filter_by(action="vendor_deleted").one().vendor_name == "Acme"


def test_names_are_escaped_everywhere(signed_in, add_vendor):
    add_vendor(name=SCRIPT, regulations=SCRIPT)
    admin = signed_in("admin")
    admin.post("/vendors/1/questionnaire")
    for path in ("/", "/vendors/1", "/vendors/1/edit", "/audit-log"):
        text = admin.get(path).text
        assert SCRIPT not in text and "&lt;script&gt;" in text, path


def test_export_cannot_run_formulas(signed_in, add_vendor):
    add_vendor(name='=HYPERLINK("http://evil.test")', regulations="@SUM(1)")
    row = list(csv.DictReader(StringIO(signed_in("analyst").get("/export/vendors.csv").text)))[0]
    assert row["name"].startswith("'=") and row["regulations"].startswith("'@")
    assert row["control_maturity"] == "not assessed" and row["threat_score"] == "not checked"


def test_csv_safe_leaves_ordinary_values_alone():
    assert csv_safe("Acme - EU") == "Acme - EU" and csv_safe(-5) == -5 and csv_safe("\t=1") == "'\t=1"


def test_overdue_reviews_are_flagged(app, add_vendor):
    yesterday = date.today() - timedelta(days=1)
    with app.app_context():
        assert db.session.get(Vendor, add_vendor(next_review=yesterday)).review_overdue
        assert not db.session.get(Vendor, add_vendor(next_review=yesterday, status="Offboarded")).review_overdue
        assert not db.session.get(Vendor, add_vendor(next_review=date.today())).review_overdue


def test_old_answers_stop_earning_credit(app, add_vendor):
    with app.app_context():
        vendor = db.session.get(Vendor, add_vendor(criticality="High", data_sensitivity="High"))
        request, _ = Questionnaire.issue(vendor)
        request.choices, request.completed_at = BEST, utcnow() - timedelta(days=360)
        db.session.commit()
        assert (vendor.maturity, vendor.residual) == (100, 50)
        request.completed_at = utcnow() - timedelta(days=366)
        db.session.commit()
        assert (vendor.maturity, vendor.residual, vendor.answers_expired) == (None, 100, True)


def test_demo_refuses_a_database_in_use(app):
    result = app.test_cli_runner().invoke(args=["demo"])
    assert result.exit_code != 0 and "not empty" in result.output


def test_vendor_page_shows_the_working(browser, signed_in, add_vendor, send_link):
    link = send_link(add_vendor(criticality="High", data_sensitivity="Medium"))
    browser.post(link, page=link, **{**BEST, "certification": "partial", "backup": "untested"})
    page = " ".join(signed_in("viewer").get("/vendors/1").text.split())
    # 80 before controls, 85 of 100 for controls removes 42.5% = 34, leaving 46
    assert "Controls scored 85 of 100, which removes 42.5% of it</td><td>-34</td>" in page
    assert '<tr class="total"><td>Risk now</td><td>46</td></tr>' in page


def test_demo_data_covers_every_state(tmp_path):
    app = create_app({"TESTING": True, "SECRET_KEY": "x", "SQLALCHEMY_DATABASE_URI": f"sqlite:///{tmp_path / 'd.db'}"})
    result = app.test_cli_runner().invoke(args=["demo"])
    assert result.exit_code == 0, result.output
    password = next(line.split()[1] for line in result.output.splitlines() if line.strip().startswith("admin"))
    admin = Browser(app)
    assert admin.login("admin", password).status_code == 302
    page = admin.get("/").text
    for text in ("Sample data", "Waiting for reply", "Out of date", "Not assessed", "Overdue", "Set by domain detections"):
        assert text in page
    with app.app_context():
        for vendor in Vendor.query:
            assert vendor.domain.endswith(".example")
            assert admin.get(f"/vendors/{vendor.id}").status_code == 200
