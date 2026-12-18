from datetime import timedelta

import pytest

from tests.conftest import BEST
from tprm import mailer
from tprm.models import Questionnaire, Vendor, db, utcnow

SCRIPT = "<script>alert(1)</script>"


def test_vendor_answers_change_the_score(app, browser, add_vendor, send_link):
    link = send_link(add_vendor(criticality="High", data_sensitivity="High"))
    assert browser.post(link, page=link, **BEST).status_code == 200
    with app.app_context():
        assert db.session.get(Vendor, 1).residual == 50


def test_vendor_text_is_shown_as_text_not_code(browser, signed_in, add_vendor, send_link):
    """The first version ran this script in the analyst's browser."""
    link = send_link(add_vendor())
    browser.post(link, page=link, **BEST, backup_note=SCRIPT)
    page = signed_in("analyst").get("/vendors/1").text
    assert SCRIPT not in page and "&lt;script&gt;" in page


def test_free_text_cannot_change_the_score(app, browser, add_vendor, send_link):
    """The first version gave full marks to the words "not certified"."""
    link = send_link(add_vendor())
    browser.post(link, page=link, **{**BEST, "certification": "none"}, certification_note="We are not ISO certified")
    with app.app_context():
        assert db.session.get(Vendor, 1).maturity == 85


def test_a_link_works_once(browser, add_vendor, send_link):
    link = send_link(add_vendor())
    token_page = browser.get(link)
    assert token_page.status_code == 200
    assert browser.post(link, page=link, **BEST).status_code == 200
    assert browser.get(link).status_code == 410
    assert browser.post(link, page="/login", **BEST).status_code == 410


def test_two_submissions_at_once_save_only_one(app, add_vendor, send_link, monkeypatch):
    from tests.conftest import Browser
    link = send_link(add_vendor())
    first, second = Browser(app), Browser(app)
    # Both requests believe the link is still open; only the database decides.
    monkeypatch.setattr(Questionnaire, "state", "pending")
    assert first.post(link, page=link, **BEST).status_code == 200
    assert second.post(link, page=link, **{**BEST, "backup": "none"}).status_code == 410
    with app.app_context():
        assert Questionnaire.query.one().choices == BEST


def test_links_expire(app, browser, add_vendor, send_link):
    link = send_link(add_vendor())
    with app.app_context():
        Questionnaire.query.one().expires_at = utcnow() - timedelta(seconds=1)
        db.session.commit()
    assert browser.get(link).status_code == 410


def test_a_new_link_cancels_the_old_one(browser, add_vendor, send_link):
    vendor = add_vendor()
    old, new = send_link(vendor), send_link(vendor)
    assert browser.get(old).status_code == 410 and browser.get(new).status_code == 200
    assert browser.get("/q/guess").status_code == 404


def test_the_database_does_not_hold_the_link(app, add_vendor, send_link):
    token = send_link(add_vendor()).split("/")[-1]
    with app.app_context():
        path = db.engine.url.database
    assert token.encode() not in open(path, "rb").read()


@pytest.mark.parametrize("change", [
    {"access": ""}, {"access": "invented"}, {"access_note": "x" * 1001}])
def test_incomplete_answers_are_returned_not_saved(app, browser, add_vendor, send_link, change):
    link = send_link(add_vendor())
    response = browser.post(link, page=link, **{**BEST, "backup_note": "keep me", **change})
    assert response.status_code == 400 and "keep me" in response.text
    with app.app_context():
        assert Questionnaire.query.one().state == "pending"


def test_questionnaire_needs_its_csrf_token_and_a_sane_size(browser, add_vendor, send_link):
    link = send_link(add_vendor())
    assert browser.client.post(link, data=BEST).status_code == 400
    assert browser.client.post(link, data={"x": "y" * 70_000}).status_code == 413


def test_the_vendor_page_reveals_nothing_internal(browser, add_vendor, send_link):
    link = send_link(add_vendor(criticality="High", regulations="Internal remark"))
    text = browser.get(link).text
    for secret in ("Internal remark", "Criticality", "Risk", "/audit-log", "a@acme-vendor.com"):
        assert secret not in text.replace("Vendor Risk Register", "")


def test_link_is_shown_when_email_is_off_or_fails(app, signed_in, add_vendor, monkeypatch):
    add_vendor()
    analyst = signed_in("analyst")
    page = analyst.post("/vendors/1/questionnaire").text
    assert "Copy this link" in page and "https://tprm.test/q/" in page
    app.config.update(SENDGRID_API_KEY="k", SENDGRID_FROM_EMAIL="me@tprm.test")
    monkeypatch.setattr(mailer.requests, "post", lambda *a, **k: type("R", (), {"status_code": 403}))
    assert "could not be sent" in analyst.post("/vendors/1/questionnaire").text


def test_email_contents(app, signed_in, add_vendor, monkeypatch):
    sent = {}
    app.config.update(SENDGRID_API_KEY="k", SENDGRID_FROM_EMAIL="me@tprm.test")
    monkeypatch.setattr(mailer.requests, "post",
                        lambda url, **k: sent.update(k) or type("R", (), {"status_code": 202}))
    add_vendor()
    assert "Questionnaire sent" in signed_in("analyst").post("/vendors/1/questionnaire").text
    message = sent["json"]
    assert message["personalizations"] == [{"to": [{"email": "a@acme-vendor.com"}]}]
    assert "https://tprm.test/q/" in message["content"][0]["value"]
    assert message["tracking_settings"]["click_tracking"]["enable"] is False and sent["timeout"]
