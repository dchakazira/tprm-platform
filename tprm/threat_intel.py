"""VirusTotal domain lookups.

The free public API allows 4 requests a minute and 500 a day, and may not be
used in commercial products or business workflows.
https://docs.virustotal.com/reference/public-vs-premium-api
"""

from __future__ import annotations

from datetime import timedelta

import requests
from flask import current_app

from . import scoring
from .models import Alert, ThreatCheck, Vendor, db, utcnow

API_URL = "https://www.virustotal.com/api/v3/domains/"
TIMEOUT_SECONDS = 10
PER_MINUTE, PER_DAY = 4, 500
# Names set aside for documentation and testing (RFC 2606 and RFC 6761).
RESERVED = ("example", "test", "invalid", "localhost", "example.com", "example.net", "example.org")


def is_reserved(domain: str) -> bool:
    return any(domain == name or domain.endswith("." + name) for name in RESERVED)


def lookups_left() -> int:
    def used(period: timedelta) -> int:
        return ThreatCheck.query.filter(ThreatCheck.source == "virustotal",
                                        ThreatCheck.checked_at > utcnow() - period).count()
    return max(0, min(PER_MINUTE - used(timedelta(minutes=1)), PER_DAY - used(timedelta(days=1))))


def why_not(vendor: Vendor) -> str | None:
    """Reason this vendor cannot be checked right now, or None."""
    if is_reserved(vendor.domain):
        return f"{vendor.domain} is a reserved sample domain, so it was not looked up."
    if not current_app.config["VIRUSTOTAL_API_KEY"]:
        return "Domain checks are off. Add VIRUSTOTAL_API_KEY to turn them on."
    if lookups_left() == 0:
        return "The VirusTotal free limit (4 a minute, 500 a day) is used up. Try again shortly."
    return None


def check(vendor: Vendor) -> ThreatCheck:
    """Look up one vendor and raise an alert if things got worse. The caller commits."""
    was = vendor.threat or 0
    result = ThreatCheck(vendor=vendor, domain=vendor.domain, checked_at=utcnow(), **_lookup(vendor.domain))
    db.session.add(result)
    if result.ok:
        now = scoring.threat_score(result.malicious, result.suspicious)
        if now > was:
            db.session.add(Alert(vendor=vendor, message=(
                f"{vendor.domain}: {result.malicious} malicious and {result.suspicious} suspicious "
                f"verdicts from {result.engines} engines. Threat score went from {was} to {now}.")))
    return result


def _lookup(domain: str) -> dict:
    try:
        response = requests.get(API_URL + domain, timeout=TIMEOUT_SECONDS, allow_redirects=False,
                                headers={"x-apikey": current_app.config["VIRUSTOTAL_API_KEY"]})
    except requests.RequestException as error:
        # Keep the error type only: full messages can include request details.
        current_app.logger.warning("VirusTotal lookup failed: %s", type(error).__name__)
        return {"ok": False, "error": "VirusTotal could not be reached."}
    if response.status_code != 200:
        reason = {401: "VirusTotal rejected the API key.", 404: "VirusTotal has no record of this domain.",
                  429: "The VirusTotal limit was reached."}
        return {"ok": False, "error": reason.get(response.status_code, f"VirusTotal returned error {response.status_code}.")}
    try:
        stats = response.json()["data"]["attributes"]["last_analysis_stats"]
        counts = {name: int(count) for name, count in stats.items()}
        malicious, suspicious = counts["malicious"], counts["suspicious"]
        if min(counts.values()) < 0 or sum(counts.values()) == 0:
            raise ValueError("no verdicts")
    except (ValueError, KeyError, TypeError, AttributeError):
        return {"ok": False, "error": "VirusTotal sent no usable verdicts for this domain."}
    return {"ok": True, "error": "", "malicious": malicious, "suspicious": suspicious,
            "engines": sum(counts.values())}
