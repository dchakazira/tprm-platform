import pytest
import requests

from tprm import threat_intel
from tprm.models import Alert, ThreatCheck, Vendor, db


class Reply:
    def __init__(self, status=200, body=None):
        self.status_code, self._body = status, body

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


def verdicts(malicious=0, suspicious=0, harmless=60):
    return Reply(body={"data": {"attributes": {"last_analysis_stats": {
        "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": 20}}}})


@pytest.fixture
def virustotal(app, monkeypatch):
    app.config["VIRUSTOTAL_API_KEY"] = "test-key"
    calls, replies = [], []

    def get(url, **options):
        calls.append((url, options))
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply
    monkeypatch.setattr(threat_intel.requests, "get", get)
    return calls, replies


def test_request_is_bounded_and_the_key_stays_in_the_header(signed_in, add_vendor, virustotal):
    calls, replies = virustotal
    add_vendor()
    replies.append(verdicts())
    signed_in("analyst").post("/vendors/1/check")
    url, options = calls[0]
    assert url == "https://www.virustotal.com/api/v3/domains/acme-vendor.com"
    assert options["timeout"] and options["headers"] == {"x-apikey": "test-key"} and not options["allow_redirects"]


def test_alerts_appear_when_things_get_worse_only(app, add_vendor, virustotal):
    _, replies = virustotal
    with app.app_context():
        vendor = db.session.get(Vendor, add_vendor())
        counts = []
        # clean, flagged, same again, worse, clean, flagged again
        for malicious in (0, 1, 1, 4, 0, 1):
            replies.append(verdicts(malicious))
            threat_intel.check(vendor)
            db.session.commit()
            counts.append(Alert.query.count())
        assert counts == [0, 1, 1, 2, 2, 3]


@pytest.mark.parametrize("reply", [
    Reply(401), Reply(404), Reply(429), Reply(500), Reply(200), Reply(200, {"data": {}}), Reply(200, []),
    verdicts(harmless=-1), requests.Timeout("secret detail"), requests.ConnectionError("secret detail")])
def test_a_failed_lookup_never_looks_clean(app, signed_in, add_vendor, virustotal, reply):
    _, replies = virustotal
    replies += [verdicts(5), reply]
    add_vendor()
    analyst = signed_in("analyst")
    analyst.post("/vendors/1/check")
    analyst.post("/vendors/1/check")
    with app.app_context():
        assert db.session.get(Vendor, 1).threat == 80
        assert ThreatCheck.query.filter_by(ok=False).count() == 1
    assert "secret detail" not in analyst.get("/vendors/1").text


def test_zero_engines_is_not_a_clean_result(app, add_vendor, virustotal):
    virustotal[1].append(Reply(200, {"data": {"attributes": {"last_analysis_stats": {"malicious": 0, "suspicious": 0}}}}))
    with app.app_context():
        vendor = db.session.get(Vendor, add_vendor())
        assert not threat_intel.check(vendor).ok and vendor.threat is None


def test_the_free_limit_is_respected(app, signed_in, add_vendor, virustotal):
    calls, replies = virustotal
    replies += [verdicts()] * 10
    add_vendor()
    analyst = signed_in("analyst")
    for _ in range(6):
        analyst.post("/vendors/1/check")
    assert len(calls) == threat_intel.PER_MINUTE


def test_sample_domains_are_never_looked_up(signed_in, add_vendor, virustotal):
    add_vendor(domain="saltbrae.example")
    signed_in("analyst").post("/vendors/1/check")
    assert virustotal[0] == []


def test_changing_the_domain_drops_the_old_result(app, add_vendor, virustotal):
    virustotal[1].append(verdicts(6))
    with app.app_context():
        vendor = db.session.get(Vendor, add_vendor())
        threat_intel.check(vendor)
        db.session.commit()
        assert vendor.threat == 90
        vendor.domain = "other-vendor.com"
        assert vendor.threat is None


def test_daily_command_checks_every_vendor_slowly(app, add_vendor, virustotal, monkeypatch):
    calls, replies = virustotal
    waits = []
    monkeypatch.setattr("tprm.cli.time.sleep", waits.append)
    replies += [verdicts()] * 2
    for values in ({}, {"domain": "b-vendor.com"}, {"domain": "c.example"}, {"domain": "d.com", "status": "Offboarded"}):
        add_vendor(**values)
    result = app.test_cli_runner().invoke(args=["check-domains"])
    assert result.exit_code == 0 and len(calls) == 2 and waits == [16]


def test_reading_an_alert(app, signed_in, add_vendor, virustotal):
    virustotal[1].append(verdicts(2))
    add_vendor()
    analyst = signed_in("analyst")
    analyst.post("/vendors/1/check")
    assert "Mark as read" in analyst.get("/alerts").text
    analyst.post("/alerts/1/read", page="/alerts")
    assert "Mark as read" not in analyst.get("/alerts").text
    with app.app_context():
        assert Alert.query.one().read_at


def test_email_network_failure_is_handled(app, monkeypatch, signed_in, add_vendor):
    def fail(*_args, **_kwargs):
        raise requests.Timeout
    app.config.update(SENDGRID_API_KEY="k", SENDGRID_FROM_EMAIL="me@tprm.test")
    monkeypatch.setattr("tprm.mailer.requests.post", fail)
    add_vendor()
    assert "could not be sent" in signed_in("analyst").post("/vendors/1/questionnaire").text
