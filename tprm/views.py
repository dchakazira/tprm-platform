"""Web pages. Anything that changes data is a POST protected against cross-site requests."""

from __future__ import annotations

import csv
from datetime import date
from io import StringIO

from flask import Blueprint, Response, abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user
from sqlalchemy import update
from werkzeug.security import check_password_hash, generate_password_hash

from . import mailer, scoring, threat_intel
from .models import CATEGORIES, STATUSES, Alert, AuditLog, Questionnaire, User, Vendor, db, utcnow
from .security import audit, clean_domain, clean_email, csv_safe, login_blocked, record_failed_login, role_required

bp = Blueprint("main", __name__)
editors = role_required("admin", "analyst")
NOTE_LIMIT = 1000
# Checked when the username is unknown, so both failures take about the same time.
_DUMMY_HASH = generate_password_hash("no account uses this")


@bp.app_context_processor
def template_values():
    signed_in = current_user.is_authenticated
    can_edit = signed_in and current_user.role in ("admin", "analyst")
    return {
        "can_edit": can_edit,
        "is_admin": signed_in and current_user.role == "admin",
        "unread": Alert.query.filter_by(read_at=None).count() if can_edit else 0,
        "level": scoring.level,
        "today": date.today(),
    }


def get_vendor(vendor_id: int) -> Vendor:
    return db.get_or_404(Vendor, vendor_id)


# --- Signing in and out -----------------------------------------------------

@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("main.index"))
    if request.method == "GET":
        return render_template("login.html", error=None)

    username = request.form.get("username", "").strip().lower()[:80]
    password = request.form.get("password", "")[:1000]
    ip = request.remote_addr or "unknown"
    if login_blocked(username, ip):
        abort(429)

    user = User.query.filter_by(username=username).first()
    matches = check_password_hash(user.password_hash if user else _DUMMY_HASH, password)
    if not (user and matches and user.enabled):
        record_failed_login(username, ip)
        # People sometimes type a password in the username box, so unknown names are not logged.
        audit("login_failed", actor=user.username if user else "unknown account", details=f"From {ip}")
        db.session.commit()
        return render_template("login.html", error="Wrong username or password."), 401

    session.clear()
    session.permanent = True
    login_user(user)
    audit("login", actor=user.username, details=f"From {ip}")
    db.session.commit()
    return redirect(url_for("main.index"))


@bp.post("/logout")
@login_required
def logout():
    audit("logout")
    # The session lives in the browser's cookie, so this also ends any copied cookie.
    current_user.session_version += 1
    db.session.commit()
    logout_user()
    session.clear()
    return redirect(url_for("main.login"))


# --- Vendors ----------------------------------------------------------------

@bp.get("/")
@login_required
def index():
    vendors = sorted(Vendor.query.all(), key=lambda v: (v.status == "Offboarded", -v.residual, v.name.lower()))
    active = [v for v in vendors if v.status != "Offboarded"]
    return render_template(
        "index.html", vendors=vendors,
        counts={
            "attention": sum(v.needs_attention for v in active),
            "unassessed": sum(v.maturity is None for v in active),
            "waiting": sum(v.open_request is not None for v in active),
            "overdue": sum(v.review_overdue for v in active),
        },
        sample=any(c.source == "sample" for v in vendors for c in v.checks))


def read_vendor_form() -> tuple[dict, list[str]]:
    form = request.form
    errors = []
    values = {
        "name": " ".join(form.get("name", "").split()),
        "domain": clean_domain(form.get("domain", "")),
        "email": clean_email(form.get("email", "")),
        "regulations": " ".join(form.get("regulations", "").split()),
        "personal_data": form.get("personal_data") == "yes",
        "next_review": None,
    }
    if not 1 <= len(values["name"]) <= 100:
        errors.append("Enter a vendor name of up to 100 characters.")
    if not values["domain"]:
        errors.append("Enter a website such as vendor.com.")
    if not values["email"]:
        errors.append("Enter one valid contact email.")
    if len(values["regulations"]) > 100:
        errors.append("Keep regulations under 100 characters.")
    for field, allowed in (("category", CATEGORIES), ("status", STATUSES),
                           ("criticality", scoring.RATINGS), ("data_sensitivity", scoring.RATINGS)):
        values[field] = form.get(field, "")
        if values[field] not in allowed:
            errors.append(f"Choose a listed {field.replace('_', ' ')}.")
    if form.get("next_review"):
        try:
            values["next_review"] = date.fromisoformat(form["next_review"])
        except ValueError:
            errors.append("Enter the review date as YYYY-MM-DD.")
    return values, errors


def vendor_form(vendor, errors=()):
    shown = request.form if request.method == "POST" else None
    return render_template("vendor_form.html", vendor=vendor, errors=errors, form=shown, categories=CATEGORIES,
                           statuses=STATUSES, ratings=scoring.RATINGS), 400 if errors else 200


@bp.route("/vendors/new", methods=["GET", "POST"])
@editors
def add_vendor():
    if request.method == "GET":
        return vendor_form(None)
    values, errors = read_vendor_form()
    if errors:
        return vendor_form(None, errors)
    vendor = Vendor(**values)
    db.session.add(vendor)
    audit("vendor_added", vendor)
    db.session.commit()
    flash("Vendor added. Send a questionnaire next: until it is answered, controls earn no credit.")
    return redirect(url_for("main.vendor", vendor_id=vendor.id))


@bp.get("/vendors/<int:vendor_id>")
@login_required
def vendor(vendor_id: int):
    item = get_vendor(vendor_id)
    answers = item.answers
    return render_template("vendor.html", vendor=item, questions=scoring.QUESTIONS,
                           gaps=scoring.gaps(answers.choices) if answers else [],
                           credit=scoring.MAX_CONTROL_CREDIT * (item.maturity or 0),
                           removed=item.inherent - scoring.residual_risk(item.inherent, item.maturity, None),
                           check_blocked=threat_intel.why_not(item))


@bp.route("/vendors/<int:vendor_id>/edit", methods=["GET", "POST"])
@editors
def edit_vendor(vendor_id: int):
    item = get_vendor(vendor_id)
    if request.method == "GET":
        return vendor_form(item)
    values, errors = read_vendor_form()
    if errors:
        return vendor_form(item, errors)
    changes = [f"{k}: {getattr(item, k)} > {v}" for k, v in values.items() if getattr(item, k) != v]
    for field, value in values.items():
        setattr(item, field, value)
    if changes:
        audit("vendor_edited", item, "; ".join(changes))
        db.session.commit()
        flash("Changes saved.")
    return redirect(url_for("main.vendor", vendor_id=item.id))


@bp.post("/vendors/<int:vendor_id>/delete")
@role_required("admin")
def delete_vendor(vendor_id: int):
    item = get_vendor(vendor_id)
    audit("vendor_deleted", item, f"{len(item.questionnaires)} questionnaires and {len(item.checks)} checks removed")
    db.session.delete(item)
    db.session.commit()
    flash(f"{item.name} was deleted.")
    return redirect(url_for("main.index"))


@bp.post("/vendors/<int:vendor_id>/check")
@editors
def check_vendor(vendor_id: int):
    item = get_vendor(vendor_id)
    reason = threat_intel.why_not(item)
    if reason:
        flash(reason)
    else:
        result = threat_intel.check(item)
        audit("domain_checked", item, result.error or f"{result.malicious} malicious, {result.suspicious} suspicious")
        db.session.commit()
        flash(result.error or f"Checked {item.domain} against {result.engines} engines.")
    return redirect(url_for("main.vendor", vendor_id=item.id))


# --- Questionnaires ---------------------------------------------------------

@bp.post("/vendors/<int:vendor_id>/questionnaire")
@editors
def send_questionnaire(vendor_id: int):
    item = get_vendor(vendor_id)
    invitation, token = Questionnaire.issue(item)
    audit("questionnaire_created", item)
    db.session.commit()
    path = url_for("main.questionnaire", token=token)
    base = current_app.config["APP_BASE_URL"]
    link = base + path if base else url_for("main.questionnaire", token=token, _external=True)
    sent = None
    if mailer.enabled() and not threat_intel.is_reserved(item.domain):
        sent = mailer.send_link(item, link, invitation.expires_at)
        audit("questionnaire_emailed" if sent else "questionnaire_email_failed", item)
        db.session.commit()
    return render_template("link.html", vendor=item, link=link, sent=sent, expires=invitation.expires_at)


@bp.route("/q/<token>", methods=["GET", "POST"])
def questionnaire(token: str):
    item = Questionnaire.query.filter_by(token_hash=Questionnaire.hash_token(token)).first_or_404()
    if item.state != "pending":
        return render_template("questionnaire_closed.html", state=item.state), 410
    if request.method == "GET":
        return render_template("questionnaire.html", vendor=item.vendor, questions=scoring.QUESTIONS,
                               note_limit=NOTE_LIMIT, errors={}, form={})

    choices, notes, errors = {}, {}, {}
    for question in scoring.QUESTIONS:
        choice = request.form.get(question.key, "")
        note = request.form.get(f"{question.key}_note", "").strip()
        if not question.option(choice):
            errors[question.key] = "Choose one answer."
        elif len(note) > NOTE_LIMIT:
            errors[question.key] = f"Keep the note under {NOTE_LIMIT} characters."
        choices[question.key], notes[question.key] = choice, note
    if errors:
        return render_template("questionnaire.html", vendor=item.vendor, questions=scoring.QUESTIONS,
                               note_limit=NOTE_LIMIT, errors=errors, form=request.form), 400

    # One conditional update, so two submissions at the same moment cannot both be accepted.
    saved = db.session.execute(
        update(Questionnaire)
        .where(Questionnaire.id == item.id, Questionnaire.completed_at.is_(None), Questionnaire.revoked.is_(False))
        .values(choices=choices, notes=notes, completed_at=utcnow())
        .execution_options(synchronize_session=False))
    if saved.rowcount != 1:
        db.session.rollback()
        return render_template("questionnaire_closed.html", state="completed"), 410
    audit("questionnaire_completed", item.vendor, actor="vendor link")
    db.session.commit()
    return render_template("questionnaire_closed.html", state="thanks")


# --- Alerts, records and exports --------------------------------------------

@bp.get("/alerts")
@editors
def alerts():
    items = Alert.query.order_by(Alert.read_at.isnot(None), Alert.id.desc()).limit(200).all()
    return render_template("alerts.html", alerts=items)


@bp.post("/alerts/<int:alert_id>/read")
@editors
def read_alert(alert_id: int):
    item = db.get_or_404(Alert, alert_id)
    if item.read_at is None:
        item.read_at = utcnow()
        audit("alert_read", item.vendor, item.message)
        db.session.commit()
    return redirect(url_for("main.alerts"))


@bp.get("/audit-log")
@role_required("admin")
def audit_log():
    return render_template("audit_log.html", entries=AuditLog.query.order_by(AuditLog.id.desc()).limit(300).all())


@bp.get("/method")
@login_required
def method():
    grid = {c: {d: scoring.inherent_risk(c, d) for d in scoring.RATINGS} for c in scoring.RATINGS}
    return render_template("method.html", grid=grid, ratings=scoring.RATINGS, questions=scoring.QUESTIONS)


@bp.get("/export/vendors.csv")
@editors
def export_vendors():
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(["name", "domain", "email", "category", "status", "criticality", "data_sensitivity",
                     "personal_data", "regulations", "next_review", "inherent_risk", "control_maturity",
                     "threat_score", "residual_risk", "level", "follow_ups"])
    for v in Vendor.query.order_by(Vendor.name).all():
        follow_ups = " | ".join(text for _, text in scoring.gaps(v.answers.choices)) if v.answers else ""
        writer.writerow(map(csv_safe, [
            v.name, v.domain, v.email, v.category, v.status, v.criticality, v.data_sensitivity,
            "yes" if v.personal_data else "no", v.regulations, v.next_review or "", v.inherent,
            "not assessed" if v.maturity is None else v.maturity,
            "not checked" if v.threat is None else v.threat, v.residual, v.level, follow_ups]))
    audit("vendors_exported")
    db.session.commit()
    return Response(output.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=vendors.csv"})
