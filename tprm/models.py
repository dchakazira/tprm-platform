"""Database tables. Scores are worked out when needed, never stored, so they cannot go stale."""

from __future__ import annotations

import hashlib
import secrets
from datetime import UTC, date, datetime, timedelta

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import event
from sqlalchemy.engine import Engine
from werkzeug.security import check_password_hash, generate_password_hash

from . import scoring

db = SQLAlchemy()

ROLES = ("admin", "analyst", "viewer")
CATEGORIES = ("Cloud", "Payment", "HR", "IT", "Marketing", "Supplies", "Other")
STATUSES = ("Onboarding", "Active", "Under review", "Offboarded")

LINK_LIFETIME = timedelta(days=30)
ANSWERS_VALID_FOR = timedelta(days=365)


def utcnow() -> datetime:
    """Current UTC time without tzinfo, because SQLite does not keep it."""
    return datetime.now(UTC).replace(tzinfo=None)


@event.listens_for(Engine, "connect")
def _sqlite_foreign_keys(connection, _record):
    if type(connection).__module__.startswith("sqlite3"):
        connection.execute("PRAGMA foreign_keys=ON")


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)  # stored in lower case
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default="viewer")
    enabled = db.Column(db.Boolean, nullable=False, default=True)
    session_version = db.Column(db.Integer, nullable=False, default=1)

    @property
    def is_active(self) -> bool:
        return self.enabled

    def get_id(self) -> str:
        # Raising session_version ends every session this user has open.
        return f"{self.id}:{self.session_version}"

    def set_password(self, password: str) -> None:
        self.password_hash = generate_password_hash(password)
        self.session_version = (self.session_version or 0) + 1

    def check_password(self, password: str) -> bool:
        return check_password_hash(self.password_hash, password)


class Vendor(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    domain = db.Column(db.String(253), nullable=False)
    email = db.Column(db.String(254), nullable=False)
    category = db.Column(db.String(50), nullable=False, default="Other")
    criticality = db.Column(db.String(20), nullable=False, default="Medium")
    data_sensitivity = db.Column(db.String(20), nullable=False, default="Medium")
    status = db.Column(db.String(20), nullable=False, default="Onboarding")
    personal_data = db.Column(db.Boolean, nullable=False, default=False)
    regulations = db.Column(db.String(100), nullable=False, default="")
    next_review = db.Column(db.Date)

    questionnaires = db.relationship(
        "Questionnaire", back_populates="vendor", cascade="all, delete-orphan",
        order_by="Questionnaire.id.desc()", lazy="selectin")
    checks = db.relationship(
        "ThreatCheck", back_populates="vendor", cascade="all, delete-orphan",
        order_by="ThreatCheck.id.desc()", lazy="selectin")
    alerts = db.relationship(
        "Alert", back_populates="vendor", cascade="all, delete-orphan",
        order_by="Alert.id.desc()")

    @property
    def answers(self) -> Questionnaire | None:
        """The newest completed questionnaire, however old."""
        return next((q for q in self.questionnaires if q.completed_at), None)

    @property
    def answers_expired(self) -> bool:
        return bool(self.answers) and utcnow() - self.answers.completed_at > ANSWERS_VALID_FOR

    @property
    def open_request(self) -> Questionnaire | None:
        return next((q for q in self.questionnaires if q.state == "pending"), None)

    @property
    def last_check(self) -> ThreatCheck | None:
        """The newest check of the current domain that worked. A failed lookup never replaces it."""
        return next((c for c in self.checks if c.ok and c.domain == self.domain), None)

    @property
    def inherent(self) -> int:
        return scoring.inherent_risk(self.criticality, self.data_sensitivity)

    @property
    def maturity(self) -> int | None:
        if not self.answers or self.answers_expired:
            return None
        return scoring.control_maturity(self.answers.choices)

    @property
    def threat(self) -> int | None:
        check = self.last_check
        return scoring.threat_score(check.malicious, check.suspicious) if check else None

    @property
    def residual(self) -> int:
        return scoring.residual_risk(self.inherent, self.maturity, self.threat)

    @property
    def level(self) -> str:
        return scoring.level(self.residual)

    @property
    def threat_sets_score(self) -> bool:
        return self.residual > scoring.residual_risk(self.inherent, self.maturity, None)

    @property
    def review_overdue(self) -> bool:
        return (self.status != "Offboarded" and self.next_review is not None
                and self.next_review < date.today())

    @property
    def needs_attention(self) -> bool:
        return self.status != "Offboarded" and self.level in ("High", "Critical")


class Questionnaire(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id", ondelete="CASCADE"), nullable=False)
    # Only a hash is kept, so a copied database does not contain working links.
    token_hash = db.Column(db.String(64), unique=True, nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)
    completed_at = db.Column(db.DateTime)
    revoked = db.Column(db.Boolean, nullable=False, default=False)
    choices = db.Column(db.JSON, nullable=False, default=dict)
    notes = db.Column(db.JSON, nullable=False, default=dict)

    vendor = db.relationship("Vendor", back_populates="questionnaires")

    @staticmethod
    def hash_token(token: str) -> str:
        return hashlib.sha256(token.encode()).hexdigest()

    @classmethod
    def issue(cls, vendor: Vendor) -> tuple[Questionnaire, str]:
        """Create a one-time link and cancel any earlier one that is still open."""
        for old in vendor.questionnaires:
            if old.completed_at is None:
                old.revoked = True
        token = secrets.token_urlsafe(32)
        request = cls(vendor=vendor, token_hash=cls.hash_token(token),
                      expires_at=utcnow() + LINK_LIFETIME)
        db.session.add(request)
        return request, token

    @property
    def state(self) -> str:
        if self.completed_at:
            return "completed"
        if self.revoked:
            return "revoked"
        return "expired" if utcnow() > self.expires_at else "pending"


class ThreatCheck(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id", ondelete="CASCADE"), nullable=False)
    checked_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    source = db.Column(db.String(20), nullable=False, default="virustotal")  # or "sample"
    domain = db.Column(db.String(253), nullable=False)
    ok = db.Column(db.Boolean, nullable=False)
    malicious = db.Column(db.Integer, nullable=False, default=0)
    suspicious = db.Column(db.Integer, nullable=False, default=0)
    engines = db.Column(db.Integer, nullable=False, default=0)
    error = db.Column(db.String(200), nullable=False, default="")

    vendor = db.relationship("Vendor", back_populates="checks")


class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id", ondelete="CASCADE"), nullable=False)
    message = db.Column(db.String(300), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    read_at = db.Column(db.DateTime)

    vendor = db.relationship("Vendor", back_populates="alerts")


class AuditLog(db.Model):
    """Names are copied in, so entries still make sense after a vendor or user is gone."""

    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    actor = db.Column(db.String(80), nullable=False)
    action = db.Column(db.String(50), nullable=False)
    vendor_name = db.Column(db.String(100), nullable=False, default="")
    details = db.Column(db.String(500), nullable=False, default="")


class FailedLogin(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow, index=True)
    ip = db.Column(db.String(45), nullable=False)
    username = db.Column(db.String(80), nullable=False)
