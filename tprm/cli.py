"""Commands, run as: python -m tprm COMMAND"""

from __future__ import annotations

import secrets
import time
from datetime import date, timedelta

import click
from flask import Flask, current_app
from flask.cli import with_appcontext

from . import threat_intel
from .models import ROLES, Alert, Questionnaire, ThreatCheck, User, Vendor, db, utcnow
from .security import audit, password_problem


def register_commands(app: Flask) -> None:
    for command in (serve, init_db, demo, create_user, reset_password, disable_user, list_users, check_domains):
        app.cli.add_command(command)


@click.command("serve")
@click.option("--host", default="127.0.0.1", show_default=True)
@click.option("--port", default=5000, show_default=True)
@with_appcontext
def serve(host: str, port: int):
    """Start the app with the Waitress server."""
    from waitress import serve as run

    db.create_all()
    if not User.query.first():
        click.echo("There are no users yet. Run 'python -m tprm demo' or 'python -m tprm create-user NAME --role admin'.")
    click.echo(f"Open http://{host}:{port} in your browser. Press Ctrl+C to stop.")
    run(current_app._get_current_object(), host=host, port=port, ident=None)


@click.command("init-db")
@with_appcontext
def init_db():
    """Create the database tables."""
    db.create_all()
    click.echo("Database ready.")


def _ask_password(username: str) -> str:
    password = click.prompt("Password", hide_input=True, confirmation_prompt=True)
    problem = password_problem(password, username)
    if problem:
        raise click.ClickException(problem)
    return password


def _find(username: str) -> User:
    user = User.query.filter_by(username=username.strip().lower()).first()
    if not user:
        raise click.ClickException("There is no user with that name.")
    return user


@click.command("create-user")
@click.argument("username")
@click.option("--role", type=click.Choice(ROLES), default="viewer", show_default=True)
@with_appcontext
def create_user(username: str, role: str):
    """Add a user. There is no public sign-up page."""
    db.create_all()
    username = username.strip().lower()
    if not 1 <= len(username) <= 80:
        raise click.ClickException("Use a name of 1 to 80 characters.")
    if User.query.filter_by(username=username).first():
        raise click.ClickException("That name is taken.")
    user = User(username=username, role=role)
    user.set_password(_ask_password(username))
    db.session.add(user)
    audit("user_created", actor="command line", details=f"{username} as {role}")
    db.session.commit()
    click.echo(f"Created {username} ({role}).")


@click.command("reset-password")
@click.argument("username")
@with_appcontext
def reset_password(username: str):
    """Set a new password and sign the user out everywhere."""
    user = _find(username)
    user.set_password(_ask_password(user.username))
    audit("password_reset", actor="command line", details=user.username)
    db.session.commit()
    click.echo("Password changed.")


@click.command("disable-user")
@click.argument("username")
@with_appcontext
def disable_user(username: str):
    """Block a user and end their sessions at once."""
    user = _find(username)
    user.enabled = False
    audit("user_disabled", actor="command line", details=user.username)
    db.session.commit()
    click.echo(f"{user.username} can no longer sign in.")


@click.command("list-users")
@with_appcontext
def list_users():
    """Show every user and role."""
    for user in User.query.order_by(User.username):
        click.echo(f"{user.username:<24}{user.role:<10}{'' if user.enabled else 'disabled'}")


@click.command("check-domains")
@with_appcontext
def check_domains():
    """Check every vendor's domain, pacing lookups. Run it daily with a scheduler."""
    if not current_app.config["VIRUSTOTAL_API_KEY"]:
        raise click.ClickException("Set VIRUSTOTAL_API_KEY first.")
    ids = [v.id for v in Vendor.query.filter(Vendor.status != "Offboarded") if not threat_intel.is_reserved(v.domain)]
    for position, vendor_id in enumerate(ids):
        if position:
            time.sleep(60 / threat_intel.PER_MINUTE + 1)
        vendor = db.session.get(Vendor, vendor_id)
        if vendor is None:
            continue
        reason = threat_intel.why_not(vendor)
        if reason:
            click.echo(f"Stopped: {reason}")
            break
        result = threat_intel.check(vendor)
        audit("domain_checked", vendor, result.error, actor="scheduled check")
        db.session.commit()
        click.echo(f"{vendor.domain}: {result.error or f'threat score {vendor.threat}'}")


# Invented vendors. ".example" names are reserved and can never be real websites.
# name, category, criticality, sensitivity, status, regulations, review in days,
# answers (None = never sent, "sent" = waiting), days since answers, detections
SAMPLES = (
    ("Tollgrove Payments", "Payment", "High", "High", "Active", "PCI DSS, GDPR", 45,
     ("current", "both", "none", "full", "tested", "tested"), 30, (0, 0)),
    ("Saltbrae Checkout", "Payment", "High", "High", "Under review", "PCI DSS", -12,
     ("partial", "both", "open", "partial", "untested", "untested"), 60, (5, 1)),
    ("Brackwater Cloud Backup", "Cloud", "High", "High", "Onboarding", "GDPR", 14, "sent", 0, None),
    ("Marlowick Payroll", "HR", "Medium", "High", "Active", "GDPR", 90,
     ("partial", "both", "closed", "full", "untested", "tested"), 120, (0, 0)),
    ("Oakrill IT Support", "IT", "High", "Medium", "Active", "GDPR", 20,
     ("none", "one", "none", "partial", "none", "unsure"), 200, (0, 0)),
    ("Dunmarsh File Sharing", "Cloud", "Low", "Low", "Active", "", 60,
     ("none", "both", "none", "partial", "untested", "untested"), 80, (3, 1)),
    ("Fennimoor Marketing", "Marketing", "Medium", "Medium", "Active", "GDPR", 30,
     ("partial", "both", "none", "full", "untested", "untested"), 400, (0, 1)),
    ("Quillfern Office Supplies", "Supplies", "Low", "Low", "Active", "", 150, None, 0, (0, 0)),
)


@click.command("demo")
@with_appcontext
def demo():
    """Fill an empty database with invented vendors and three users."""
    from . import scoring

    if current_app.config["PRODUCTION"]:
        raise click.ClickException("Sample data is not allowed in production.")
    db.create_all()
    if Vendor.query.first() or User.query.first():
        raise click.ClickException("The database is not empty, so nothing was changed.")

    for name, category, criticality, sensitivity, status, regulations, review, answers, age, found in SAMPLES:
        slug = name.lower().replace(" ", "") + ".example"
        vendor = Vendor(name=name, domain=slug, email=f"security@{slug}", category=category, criticality=criticality,
                        data_sensitivity=sensitivity, status=status, regulations=regulations,
                        personal_data="GDPR" in regulations, next_review=date.today() + timedelta(days=review))
        db.session.add(vendor)
        if answers:
            request, _ = Questionnaire.issue(vendor)
            if answers != "sent":
                request.choices = dict(zip((q.key for q in scoring.QUESTIONS), answers, strict=True))
                request.completed_at = utcnow() - timedelta(days=age)
                request.created_at = request.completed_at - timedelta(days=6)
                request.expires_at = request.created_at + timedelta(days=30)
        if found:
            db.session.add(ThreatCheck(vendor=vendor, source="sample", domain=slug, ok=True, malicious=found[0],
                                       suspicious=found[1], engines=90, checked_at=utcnow() - timedelta(days=1)))
            score = scoring.threat_score(*found)
            if score:
                db.session.add(Alert(vendor=vendor, created_at=utcnow() - timedelta(days=1), message=(
                    f"{slug}: {found[0]} malicious and {found[1]} suspicious verdicts from 90 engines. "
                    f"Threat score went from 0 to {score}.")))
    click.echo("Sample vendors added. Sign in with one of these. The passwords are shown only once:\n")
    for role in ROLES:
        password = "-".join(secrets.token_hex(2) for _ in range(4))
        user = User(username=role, role=role)
        user.set_password(password)
        db.session.add(user)
        click.echo(f"  {role:<10}{password}")
    audit("demo_created", actor="command line")
    db.session.commit()
    click.echo("\nNext: python -m tprm serve")
