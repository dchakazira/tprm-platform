import os
from urllib.parse import urlparse

from functools import wraps

from dotenv import load_dotenv
from flask import Flask, render_template, request, redirect, abort, url_for, Response
from flask_login import UserMixin, LoginManager, login_user, login_required, logout_user, current_user
from flask_wtf import CSRFProtect
from werkzeug.security import generate_password_hash, check_password_hash
from flask_sqlalchemy import SQLAlchemy
from virus_total import check_domain
from datetime import datetime
import secrets
from email_sender import send_questionnaire_email
from ai_analysis import analyze_questionnaire, generate_risk_narrative

# Load environment variables from .env (for local dev)
load_dotenv()

# Initialize the app
app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("FLASK_SECRET_KEY") or secrets.token_urlsafe(32)

# Make the default SQLite path explicit (Flask uses instance-relative SQLite paths).
os.makedirs(app.instance_path, exist_ok=True)
default_sqlite_path = os.path.join(app.instance_path, "vendors.db")
default_db_uri = f"sqlite:///{default_sqlite_path}"
app.config["SQLALCHEMY_DATABASE_URI"] = os.getenv("DATABASE_URL", default_db_uri)
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
db = SQLAlchemy(app)

csrf = CSRFProtect(app)

login_manager = LoginManager()
login_manager.init_app(app)
login_manager.login_view = 'login'

# Database Models

class Vendor(db.Model):
    """
    Third-party vendor with basic GRC attributes.

    Risk-related fields are intentionally simple but map to common TPRM concepts:
    - risk_score: threat intelligence score from VirusTotal (higher = riskier)
    - criticality: business criticality (Low/Medium/High)
    - data_sensitivity: sensitivity of data handled (Low/Medium/High)
    - inherent_risk: derived from criticality + data_sensitivity
    - control_maturity_score: latest questionnaire score (0-100, higher = safer)
    - residual_risk: conservative final risk after controls
    """

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    domain = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(100), nullable=False)
    category = db.Column(db.String(50), nullable=True)

    # Threat intelligence
    risk_score = db.Column(db.Integer, default=0)

    # GRC context
    criticality = db.Column(db.String(20), default="Medium")  # Low / Medium / High
    data_sensitivity = db.Column(db.String(20), default="Medium")  # Low / Medium / High
    status = db.Column(db.String(20), default="Onboarding")  # Onboarding / Active / Under Review / Offboarded
    next_review_date = db.Column(db.Date, nullable=True)
    handles_personal_data = db.Column(db.Boolean, default=False)
    regulation_impact = db.Column(db.String(100), nullable=True)  # e.g. GDPR, PCI, HIPAA

    # Derived risk components
    inherent_risk = db.Column(db.Integer, default=0)
    control_maturity_score = db.Column(db.Integer, default=0)
    residual_risk = db.Column(db.Integer, default=0)
    ai_risk_narrative = db.Column(db.Text, nullable=True)
    ai_narrative_generated_at = db.Column(db.DateTime, nullable=True)

    def _level_to_score(self, value: str) -> int:
        value = (value or "").strip().lower()
        if value == "high":
            return 3
        if value == "medium":
            return 2
        if value == "low":
            return 1
        return 2

    def recompute_risks(self):
        """
        Recalculate inherent, control maturity, and residual risk.

        This is a deliberately simple model but demonstrates the linkage between:
        - inherent risk (criticality + data sensitivity)
        - threat intelligence (VirusTotal)
        - control maturity (questionnaire)
        """
        # Inherent risk from criticality and data sensitivity
        crit_score = self._level_to_score(self.criticality)
        data_score = self._level_to_score(self.data_sensitivity)
        self.inherent_risk = min((crit_score + data_score) * 15, 100)

        # Latest questionnaire score (higher = safer)
        latest_q = Questionnaire.query.filter_by(
            vendor_id=self.id, status="completed"
        ).order_by(Questionnaire.response_date.desc()).first()
        if latest_q and latest_q.q_score is not None:
            self.control_maturity_score = latest_q.q_score
            q_risk = 100 - latest_q.q_score
        else:
            self.control_maturity_score = 0
            q_risk = 0

        vt_risk = self.risk_score or 0

        # Residual risk is the conservative maximum of the risk indicators
        self.residual_risk = max(self.inherent_risk, vt_risk, q_risk)

    def overall_risk(self):
        """
        Backwards-compatible accessor for templates.

        Uses residual_risk if available; falls back to the earlier max(VT, questionnaire) model.
        """
        if self.residual_risk:
            return self.residual_risk

        vt_score = self.risk_score or 0
        latest_q = Questionnaire.query.filter_by(
            vendor_id=self.id, status="completed"
        ).order_by(Questionnaire.response_date.desc()).first()
        if latest_q and latest_q.q_score is not None:
            q_risk = 100 - latest_q.q_score
            return max(vt_score, q_risk)
        return vt_score

    def __repr__(self):
        return f'<Vendor {self.name}>'

    def attention_needed(self) -> bool:
        """
        Flag vendors that are both high/critical risk and operationally important.

        - Residual risk at or above 51 (High / Critical)
        - Status is Active or Under Review
        """
        risk = self.overall_risk() or 0
        return risk >= 51 and (self.status in ("Active", "Under Review"))

class Questionnaire(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey('vendor.id'), nullable=False)
    unique_link = db.Column(db.String(100), unique=True, nullable=False)
    sent_date = db.Column(db.DateTime, default=datetime.utcnow)
    response_date = db.Column(db.DateTime, nullable=True)
    status = db.Column(db.String(20), default='pending')
    q1_certifications = db.Column(db.String(500), nullable=True)
    q2_encryption = db.Column(db.String(500), nullable=True)
    q3_breaches = db.Column(db.String(500), nullable=True)
    q4_access_control = db.Column(db.String(500), nullable=True)
    q5_incident_response = db.Column(db.String(500), nullable=True)
    q6_business_continuity = db.Column(db.String(500), nullable=True)
    q_score = db.Column(db.Integer, default=0)

    # AI-assisted analysis fields (optional, populated after completion)
    ai_summary = db.Column(db.Text, nullable=True)
    ai_red_flags = db.Column(db.Text, nullable=True)
    ai_analyzed_at = db.Column(db.DateTime, nullable=True)

    vendor = db.relationship('Vendor', backref='questionnaires')

class Alert(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey('vendor.id'), nullable=False)
    alert_type = db.Column(db.String(50))
    message = db.Column(db.String(500))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    is_read = db.Column(db.Boolean, default=False)

    vendor = db.relationship('Vendor', backref='alerts')

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default="analyst")  # admin / analyst / viewer

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


class AuditLog(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=True)
    vendor_id = db.Column(db.Integer, db.ForeignKey("vendor.id"), nullable=True)
    action = db.Column(db.String(100), nullable=False)
    details = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    user = db.relationship("User")
    vendor = db.relationship("Vendor")

def normalize_domain(raw_domain: str) -> str:
    """
    Normalize user-supplied domain input.

    Accepts bare domains (example.com) or URLs (https://example.com/path) and
    returns only the hostname portion, lowercased.
    """
    value = (raw_domain or "").strip()
    if not value:
        return ""

    parsed = urlparse(value if "://" in value else f"https://{value}")
    host = (parsed.hostname or "").strip().lower()
    return host


def parse_iso_date(value: str):
    """
    Parse a YYYY-MM-DD date string into a date object.
    """
    raw = (value or "").strip()
    if not raw:
        return None
    return datetime.strptime(raw, "%Y-%m-%d").date()


def role_required(*roles):
    """
    Require the current user to have one of the given roles.
    """

    def decorator(view_func):
        @wraps(view_func)
        @login_required
        def wrapped(*args, **kwargs):
            if not getattr(current_user, "role", None) or current_user.role not in roles:
                abort(403)
            return view_func(*args, **kwargs)

        return wrapped

    return decorator


def log_action(action: str, details: str = "", vendor=None) -> None:
    """
    Write a simple audit log entry.
    """
    user_id = None
    if hasattr(current_user, "is_authenticated") and current_user.is_authenticated:
        user_id = current_user.id

    entry = AuditLog(
        user_id=user_id,
        vendor_id=vendor.id if vendor is not None else None,
        action=action,
        details=details[:500],
    )
    db.session.add(entry)

# Helper function to check all vendors for alerts
def check_all_vendors():
    vendors = Vendor.query.all()
    alerts_created = 0

    for vendor in vendors:
        if not vendor.domain:
            continue

        result = check_domain(vendor.domain)

        if result['success']:
            vendor.risk_score = result['risk_score']
            vendor.recompute_risks()

            if result['malicious'] > 0:
                existing = Alert.query.filter_by(vendor_id=vendor.id, alert_type='malicious').first()
                if not existing:
                    alert = Alert(
                        vendor_id=vendor.id,
                        alert_type='malicious',
                        message=f"Domain {vendor.domain} has {result['malicious']} malicious detection(s)!",
                        is_read=False
                    )
                    db.session.add(alert)
                    alerts_created += 1
            elif result['suspicious'] > 0:
                existing = Alert.query.filter_by(vendor_id=vendor.id, alert_type='suspicious').first()
                if not existing:
                    alert = Alert(
                        vendor_id=vendor.id,
                        alert_type='suspicious',
                        message=f"Domain {vendor.domain} has {result['suspicious']} suspicious detection(s).",
                        is_read=False
                    )
                    db.session.add(alert)
                    alerts_created += 1

    db.session.commit()
    return alerts_created

# Scoring function for questionnaires
def calculate_questionnaire_score(q1, q2, q3, q4=None, q5=None, q6=None):
    """
    Compute a simple 0–100 control maturity score from six free-text answers.

    The questions are aligned to:
    - Q1: Governance / certifications (ISO 27001, SOC 2) – NIST ID.GV, ID.RA
    - Q2: Data protection / encryption – NIST PR.DS
    - Q3: Breach history – NIST DE.AE, RS.AN
    - Q4: Access control / least privilege – NIST PR.AC
    - Q5: Incident response planning / testing – NIST RS.RP, RS.IM
    - Q6: Backup / business continuity – NIST PR.PT, RC
    """
    score = 0

    q1_lower = (q1 or "").lower()
    q2_lower = (q2 or "").lower()
    q3_lower = (q3 or "").lower()
    q4_lower = (q4 or "").lower()
    q5_lower = (q5 or "").lower()
    q6_lower = (q6 or "").lower()

    # Q1: certifications / governance
    if "iso" in q1_lower or "soc2" in q1_lower or "soc 2" in q1_lower or "certified" in q1_lower:
        score += 20
    elif "yes" in q1_lower:
        score += 15
    elif "no" in q1_lower:
        score += 0
    else:
        score += 10

    # Q2: encryption
    if "yes" in q2_lower and any(x in q2_lower for x in ["aes", "tls", "encrypt", "encryption"]):
        score += 20
    elif "yes" in q2_lower:
        score += 15
    elif "no" in q2_lower:
        score -= 10
    else:
        score += 5

    # Q3: breach history
    if "no" in q3_lower:
        score += 20
    elif "yes" in q3_lower:
        score -= 20
    else:
        score += 0

    # Q4: access control / least privilege
    if any(x in q4_lower for x in ["rbac", "role-based", "least privilege", "least-privilege", "mfa"]):
        score += 20
    elif "yes" in q4_lower:
        score += 15
    elif "no" in q4_lower:
        score += 0
    else:
        score += 5

    # Q5: incident response plan and testing
    if "yes" in q5_lower and any(x in q5_lower for x in ["tested", "tabletop", "exercise", "drill"]):
        score += 20
    elif "yes" in q5_lower:
        score += 15
    elif "no" in q5_lower:
        score += 0
    else:
        score += 5

    # Q6: backup / business continuity
    if "backup" in q6_lower and any(x in q6_lower for x in ["tested", "restore", "dr", "bc", "failover"]):
        score += 20
    elif "yes" in q6_lower:
        score += 15
    elif "no" in q6_lower:
        score += 0
    else:
        score += 5

    score = max(0, min(score, 100))
    return score

# Routes
@app.route('/')
@login_required
def index():
    vendors = Vendor.query.all()
    unread_alerts = Alert.query.filter_by(is_read=False).count()
    return render_template('index.html', vendors=vendors, alert_count=unread_alerts)

@app.route('/add', methods=['POST'])
@role_required("admin", "analyst")
def add_vendor():
    name = (request.form.get("name") or "").strip()
    domain = normalize_domain(request.form.get("domain") or "")
    email = (request.form.get("email") or "").strip()
    category = request.form.get('category')  # get category from form

    if not name or not domain or not email:
        abort(400, description="Missing required vendor fields.")

    api_result = check_domain(domain)

    risk_score = 0
    if api_result['success']:
        risk_score = api_result['risk_score']

    new_vendor = Vendor(
        name=name,
        domain=domain,
        email=email,
        category=category,
        risk_score=risk_score,
    )
    new_vendor.criticality = (request.form.get("criticality") or "Medium").strip() or "Medium"
    new_vendor.data_sensitivity = (request.form.get("data_sensitivity") or "Medium").strip() or "Medium"
    new_vendor.status = (request.form.get("status") or "Onboarding").strip() or "Onboarding"
    new_vendor.handles_personal_data = (request.form.get("handles_personal_data") == "yes")
    new_vendor.regulation_impact = (request.form.get("regulation_impact") or "").strip() or None
    new_vendor.recompute_risks()
    db.session.add(new_vendor)
    log_action("vendor_add", f"Added vendor {name} ({domain})", vendor=new_vendor)
    db.session.commit()

    return redirect('/')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""

        if not username or not password:
            abort(400, description="Username and password are required.")

        if len(password) < 8:
            abort(400, description="Password must be at least 8 characters long.")

        has_alpha = any(c.isalpha() for c in password)
        has_digit = any(c.isdigit() for c in password)
        if not (has_alpha and has_digit):
            abort(400, description="Password must contain both letters and numbers.")

        existing_user = User.query.filter_by(username=username).first()
        if existing_user:
            abort(400, description="Username already exists. Try another.")

        # First ever user becomes admin, others are analysts by default.
        has_any_user = User.query.first() is not None
        role = "analyst" if has_any_user else "admin"

        user = User(username=username, role=role)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        return redirect(url_for("login"))

    return render_template("register.html")

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        password = request.form.get("password") or ""
        user = User.query.filter_by(username=username).first()

        if user and user.check_password(password):
            login_user(user)
            log_action("login_success", f"User {username} logged in.")
            return redirect(url_for("index"))

        log_action("login_failed", f"Failed login for username {username}.")
        abort(401, description="Invalid username or password.")

    return render_template("login.html")

@app.route('/logout')
@login_required
def logout():
    log_action("logout", f"User {current_user.username} logged out.")
    logout_user()
    return redirect('/login')

@app.route('/send-questionnaire/<int:vendor_id>')
@role_required("admin", "analyst")
def send_questionnaire(vendor_id):
    vendor = Vendor.query.get_or_404(vendor_id)

    unique_id = secrets.token_urlsafe(16)
    questionnaire_link = f"http://127.0.0.1:5000/questionnaire/{unique_id}"

    questionnaire = Questionnaire(
        vendor_id=vendor.id,
        unique_link=unique_id,
        status='pending'
    )
    db.session.add(questionnaire)
    log_action("questionnaire_created", f"Questionnaire created for vendor {vendor.id}", vendor=vendor)
    db.session.commit()

    success = send_questionnaire_email(vendor.name, vendor.email, questionnaire_link)

    if success:
        return f'''
        <!DOCTYPE html>
        <html>
        <head><title>Email Sent</title></head>
        <body style="font-family: Arial; margin: 40px;">
            <h2>✅ Questionnaire sent to {vendor.name}!</h2>
            <p>Email sent to {vendor.email} with the unique link.</p>
            <p>You can also use this link for testing: <a href="{questionnaire_link}">{questionnaire_link}</a></p>
            <a href="/">Back to Dashboard</a>
        </body>
        </html>
        '''
    else:
        return f'''
        <!DOCTYPE html>
        <html>
        <head><title>Email Failed</title></head>
        <body style="font-family: Arial; margin: 40px;">
            <h2>❌ Failed to send email</h2>
            <p>Check your SendGrid configuration. The questionnaire was created but not emailed.</p>
            <p>You can manually use this link: <a href="{questionnaire_link}">{questionnaire_link}</a></p>
            <a href="/">Back to Dashboard</a>
        </body>
        </html>
        '''

@app.route('/questionnaire/<unique_link>', methods=['GET', 'POST'])
@csrf.exempt
def answer_questionnaire(unique_link):
    questionnaire = Questionnaire.query.filter_by(unique_link=unique_link).first_or_404()
    vendor = questionnaire.vendor

    if request.method == 'POST':
        q1 = request.form['q1']
        q2 = request.form['q2']
        q3 = request.form['q3']
        q4 = request.form['q4']
        q5 = request.form['q5']
        q6 = request.form['q6']

        questionnaire.q1_certifications = q1
        questionnaire.q2_encryption = q2
        questionnaire.q3_breaches = q3
        questionnaire.q4_access_control = q4
        questionnaire.q5_incident_response = q5
        questionnaire.q6_business_continuity = q6
        questionnaire.q_score = calculate_questionnaire_score(q1, q2, q3, q4, q5, q6)
        questionnaire.status = 'completed'
        questionnaire.response_date = datetime.utcnow()

        vendor.recompute_risks()
        db.session.commit()

        return '''
        <!DOCTYPE html>
        <html>
        <head><title>Thank You</title></head>
        <body style="font-family: Arial; margin: 40px;">
            <h2>✅ Thank you for completing the questionnaire!</h2>
            <p>Your responses have been recorded.</p>
        </body>
        </html>
        '''

    return f'''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Security Questionnaire for {vendor.name}</title>
        <style>
            body {{ font-family: Arial; margin: 40px; }}
            input[type=text], textarea {{ width: 100%; padding: 8px; margin: 10px 0; box-sizing: border-box; }}
            button {{ padding: 10px 20px; background-color: #4CAF50; color: white; border: none; border-radius: 5px; }}
        </style>
    </head>
    <body>
        <h1>Security Questionnaire for {vendor.name}</h1>
        <p>Please answer the following questions honestly.</p>
        <form method="POST">
            <label><strong>1. Does your company have any security certifications (e.g., ISO 27001, SOC 2)?</strong></label><br>
            <textarea name="q1" rows="3" required></textarea><br>

            <label><strong>2. Do you encrypt sensitive data both in transit and at rest?</strong></label><br>
            <textarea name="q2" rows="3" required></textarea><br>

            <label><strong>3. Have you experienced any security breaches in the last 2 years?</strong></label><br>
            <textarea name="q3" rows="3" required></textarea><br>

            <label><strong>4. Do you enforce role-based access control and least privilege for users and administrators?</strong></label><br>
            <textarea name="q4" rows="3" required></textarea><br>

            <label><strong>5. Do you maintain and test a documented incident response plan (e.g., tabletop exercises)?</strong></label><br>
            <textarea name="q5" rows="3" required></textarea><br>

            <label><strong>6. Do you have regular, tested backups and a business continuity / disaster recovery plan?</strong></label><br>
            <textarea name="q6" rows="3" required></textarea><br>

            <button type="submit">Submit Answers</button>
        </form>
    </body>
    </html>
    '''

@app.route('/view-responses/<int:vendor_id>')
@role_required("admin", "analyst")
def view_responses(vendor_id):
    vendor = Vendor.query.get_or_404(vendor_id)
    questionnaire = Questionnaire.query.filter_by(vendor_id=vendor.id, status='completed').order_by(Questionnaire.response_date.desc()).first()

    if not questionnaire:
        return "No completed questionnaire found."

    return f'''
    <!DOCTYPE html>
    <html>
    <head>
        <title>Responses from {vendor.name}</title>
        <style>
            body {{ font-family: Arial; margin: 40px; }}
            .response-box {{ background-color: #f9f9f9; padding: 20px; border-radius: 5px; margin-top: 20px; }}
            .question {{ font-weight: bold; margin-top: 20px; }}
            .answer {{ margin-left: 20px; padding: 10px; background-color: white; border-left: 3px solid #4CAF50; }}
            button {{ padding: 10px 20px; background-color: #008CBA; color: white; border: none; border-radius: 5px; cursor: pointer; }}
        </style>
    </head>
    <body>
        <h1>Responses from {vendor.name}</h1>
        <p><strong>Submitted on:</strong> {questionnaire.response_date}</p>

        <div class="response-box">
            <div class="question">1. Security certifications?</div>
            <div class="answer">{questionnaire.q1_certifications or 'No answer'}</div>

            <div class="question">2. Encrypt data in transit and at rest?</div>
            <div class="answer">{questionnaire.q2_encryption or 'No answer'}</div>

            <div class="question">3. Security breaches in last 2 years?</div>
            <div class="answer">{questionnaire.q3_breaches or 'No answer'}</div>

            <div class="question">4. Access control / least privilege?</div>
            <div class="answer">{questionnaire.q4_access_control or 'No answer'}</div>

            <div class="question">5. Incident response plan and testing?</div>
            <div class="answer">{questionnaire.q5_incident_response or 'No answer'}</div>

            <div class="question">6. Backups and business continuity / DR?</div>
            <div class="answer">{questionnaire.q6_business_continuity or 'No answer'}</div>
        </div>

        <br>
        <a href="/"><button>Back to Dashboard</button></a>
    </body>
    </html>
    '''

@app.route('/check-vendors')
@role_required("admin", "analyst")
def check_vendors():
    alerts_created = check_all_vendors()
    log_action("check_vendors", f"Checked all vendors, created {alerts_created} alerts.")
    return f"Check complete. Created {alerts_created} new alerts. <a href='/'>Back to Dashboard</a>"

@app.route("/alerts")
@role_required("admin", "analyst")
def alerts():
    unread_alerts = Alert.query.filter_by(is_read=False).count()
    items = (
        Alert.query.order_by(Alert.created_at.desc())
        .limit(200)
        .all()
    )
    return render_template("alerts.html", alerts=items, alert_count=unread_alerts)


@app.route("/vendor/<int:vendor_id>")
@role_required("admin", "analyst")
def vendor_summary(vendor_id: int):
    vendor = Vendor.query.get_or_404(vendor_id)
    # Ensure scores are up to date
    vendor.recompute_risks()
    latest_q = (
        Questionnaire.query.filter_by(vendor_id=vendor.id, status="completed")
        .order_by(Questionnaire.response_date.desc())
        .first()
    )
    alerts = (
        Alert.query.filter_by(vendor_id=vendor.id)
        .order_by(Alert.created_at.desc())
        .all()
    )
    return render_template(
        "vendor_summary.html",
        vendor=vendor,
        latest_q=latest_q,
        alerts=alerts,
    )


@app.route("/vendor/<int:vendor_id>/generate-ai-summary", methods=["POST"])
@csrf.exempt
@role_required("admin", "analyst")
def generate_ai_summary(vendor_id: int):
    """Generate and store an AI-style summary of the latest questionnaire."""
    vendor = Vendor.query.get_or_404(vendor_id)
    questionnaire = (
        Questionnaire.query.filter_by(vendor_id=vendor.id, status="completed")
        .order_by(Questionnaire.response_date.desc())
        .first()
    )
    if not questionnaire:
        abort(400, description="No completed questionnaire available for this vendor.")

    summary = analyze_questionnaire(
        questionnaire.q1_certifications,
        questionnaire.q2_encryption,
        questionnaire.q3_breaches,
        questionnaire.q4_access_control,
        questionnaire.q5_incident_response,
        questionnaire.q6_business_continuity,
        questionnaire.q_score,
    )

    questionnaire.ai_summary = summary.summary
    questionnaire.ai_red_flags = summary.red_flags
    questionnaire.ai_analyzed_at = summary.generated_at

    log_action(
        "ai_questionnaire_summary_generated",
        f"AI questionnaire summary generated for vendor {vendor.id}",
        vendor=vendor,
    )
    db.session.commit()

    return redirect(url_for("vendor_summary", vendor_id=vendor.id))


@app.route("/vendor/<int:vendor_id>/generate-risk-narrative", methods=["POST"])
@csrf.exempt
@role_required("admin", "analyst")
def generate_vendor_risk_narrative(vendor_id: int):
    """Generate and store a natural-language risk narrative for a vendor."""
    vendor = Vendor.query.get_or_404(vendor_id)
    vendor.recompute_risks()

    latest_q = (
        Questionnaire.query.filter_by(vendor_id=vendor.id, status="completed")
        .order_by(Questionnaire.response_date.desc())
        .first()
    )
    alerts = (
        Alert.query.filter_by(vendor_id=vendor.id)
        .order_by(Alert.created_at.desc())
        .all()
    )

    narrative = generate_risk_narrative(
        vendor=vendor,
        latest_questionnaire=latest_q,
        alerts=alerts,
    )

    vendor.ai_risk_narrative = narrative
    vendor.ai_narrative_generated_at = datetime.utcnow()

    log_action(
        "ai_risk_narrative_generated",
        f"AI risk narrative generated for vendor {vendor.id}",
        vendor=vendor,
    )
    db.session.commit()

    return redirect(url_for("vendor_summary", vendor_id=vendor.id))

@app.route("/alerts/<int:alert_id>/read", methods=["POST"])
@role_required("admin", "analyst")
def mark_alert_read(alert_id: int):
    alert = Alert.query.get_or_404(alert_id)
    alert.is_read = True
    log_action("alert_mark_read", f"Marked alert {alert_id} as read.", vendor=alert.vendor)
    db.session.commit()
    return redirect(url_for("alerts"))

@app.route("/edit/<int:vendor_id>", methods=["GET", "POST"])
@role_required("admin", "analyst")
def edit_vendor(vendor_id: int):
    vendor = Vendor.query.get_or_404(vendor_id)
    if request.method == "POST":
        vendor.name = (request.form.get("name") or "").strip()
        vendor.domain = normalize_domain(request.form.get("domain") or "")
        vendor.email = (request.form.get("email") or "").strip()
        vendor.category = (request.form.get("category") or "").strip() or None
        vendor.criticality = (request.form.get("criticality") or "Medium").strip() or "Medium"
        vendor.data_sensitivity = (request.form.get("data_sensitivity") or "Medium").strip() or "Medium"
        vendor.status = (request.form.get("status") or "Onboarding").strip() or "Onboarding"
        vendor.handles_personal_data = (request.form.get("handles_personal_data") == "yes")
        vendor.regulation_impact = (request.form.get("regulation_impact") or "").strip() or None
        try:
            vendor.next_review_date = parse_iso_date(request.form.get("next_review_date") or "")
        except ValueError:
            abort(400, description="Next review date must be in YYYY-MM-DD format.")
        if not vendor.name or not vendor.domain or not vendor.email:
            abort(400, description="Missing required vendor fields.")
        vendor.recompute_risks()
        log_action("vendor_edit", f"Edited vendor {vendor.id}.", vendor=vendor)
        db.session.commit()
        return redirect(url_for("index"))

    return render_template("edit_vendor.html", vendor=vendor)

@app.route("/delete/<int:vendor_id>", methods=["POST"])
@role_required("admin")
def delete_vendor(vendor_id: int):
    vendor = Vendor.query.get_or_404(vendor_id)
    log_action("vendor_delete", f"Deleted vendor {vendor.id}.", vendor=vendor)
    db.session.delete(vendor)
    db.session.commit()
    return redirect(url_for("index"))

@app.route('/methodology')
def methodology():
    return render_template('methodology.html')


@app.route("/audit-log")
@role_required("admin")
def audit_log():
    entries = (
        AuditLog.query.order_by(AuditLog.created_at.desc())
        .limit(300)
        .all()
    )
    return render_template("audit_log.html", entries=entries)


@app.route("/export/vendors")
@role_required("admin", "analyst")
def export_vendors():
    # Build a simple CSV in memory
    import csv
    from io import StringIO

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "name",
            "domain",
            "email",
            "category",
            "criticality",
            "data_sensitivity",
            "status",
            "next_review_date",
            "inherent_risk",
            "risk_score_virustotal",
            "control_maturity_score",
            "residual_risk",
            "handles_personal_data",
            "regulation_impact",
            "ai_narrative_generated_at",
            "ai_risk_narrative",
        ]
    )

    for v in Vendor.query.order_by(Vendor.id).all():
        writer.writerow(
            [
                v.id,
                v.name,
                v.domain,
                v.email,
                v.category or "",
                v.criticality or "",
                v.data_sensitivity or "",
                v.status or "",
                v.next_review_date.isoformat() if v.next_review_date else "",
                v.inherent_risk or 0,
                v.risk_score or 0,
                v.control_maturity_score or 0,
                v.residual_risk or 0,
                "yes" if v.handles_personal_data else "no",
                v.regulation_impact or "",
                v.ai_narrative_generated_at.isoformat() if v.ai_narrative_generated_at else "",
                (v.ai_risk_narrative or "").replace("\n", " ").strip()[:5000],
            ]
        )

    csv_data = output.getvalue()
    output.close()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=vendors_export.csv"},
    )


@app.route("/export/alerts")
@role_required("admin", "analyst")
def export_alerts():
    import csv
    from io import StringIO

    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(
        [
            "id",
            "vendor_id",
            "vendor_name",
            "alert_type",
            "message",
            "created_at",
            "is_read",
        ]
    )

    for a in Alert.query.order_by(Alert.created_at.desc()).all():
        writer.writerow(
            [
                a.id,
                a.vendor_id,
                a.vendor.name if a.vendor else "",
                a.alert_type or "",
                a.message or "",
                a.created_at.isoformat() if a.created_at else "",
                "yes" if a.is_read else "no",
            ]
        )

    csv_data = output.getvalue()
    output.close()

    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=alerts_export.csv"},
    )

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=os.getenv("FLASK_DEBUG", "").strip() == "1")