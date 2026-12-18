"""Sends questionnaire links through SendGrid. Optional: without a key, links are shown to copy."""

import requests
from flask import current_app, render_template


def enabled() -> bool:
    return bool(current_app.config["SENDGRID_API_KEY"] and current_app.config["SENDGRID_FROM_EMAIL"])


def send_link(vendor, link: str, expires) -> bool:
    body = render_template("email.txt", vendor=vendor, link=link, expires=expires)
    try:
        response = requests.post(
            "https://api.sendgrid.com/v3/mail/send", timeout=10,
            headers={"Authorization": f"Bearer {current_app.config['SENDGRID_API_KEY']}"},
            json={
                "personalizations": [{"to": [{"email": vendor.email}]}],
                "from": {"email": current_app.config["SENDGRID_FROM_EMAIL"]},
                "subject": "Security questionnaire",
                "content": [{"type": "text/plain", "value": body}],
                # Click tracking would pass the secret link through a third party.
                "tracking_settings": {"click_tracking": {"enable": False}},
            })
    except requests.RequestException as error:
        current_app.logger.warning("Email failed: %s", type(error).__name__)
        return False
    if response.status_code != 202:
        current_app.logger.warning("Email failed: SendGrid returned %s", response.status_code)
    return response.status_code == 202
