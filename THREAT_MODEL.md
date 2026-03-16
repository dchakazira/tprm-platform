## Threat Model – TPRM Platform

### 1. System Overview

This is a Flask-based third-party risk management (TPRM) demo platform for small and medium businesses (SMBs). It:

- Stores vendor metadata and risk attributes in SQLite.
- Pulls basic threat intelligence from VirusTotal (by domain).
- Sends vendor questionnaires via SendGrid and stores answers.
- Computes a simple risk model combining inherent risk, threat intelligence, and questionnaire-based control maturity.
- Provides alerts and a dashboard with NIST CSF tier-style visualization.

The application is designed for a single-tenant internal deployment (e.g. one SMB’s security or risk team).

---

### 2. Assets

**Data assets**
- Vendor records (name, domain, contact email, category, criticality, data sensitivity, status).
- Risk scores (VirusTotal score, inherent risk, control maturity score, residual risk).
- Questionnaire content and vendor responses (security certifications, encryption practices, breach history).
- AI-generated content: questionnaire summary, AI-identified gaps, and vendor risk narrative (stored on Questionnaire and Vendor; used in the combined AI-Assisted View on the Vendor Risk Summary).
- Alerts about malicious/suspicious domains.
- Audit log entries (who did what, when, to which vendor).

**Security-sensitive assets**
- User accounts and passwords (hashed).
- API keys/secrets:
  - `VIRUSTOTAL_API_KEY`
  - `SENDGRID_API_KEY`
  - `SENDGRID_FROM_EMAIL`
  - `FLASK_SECRET_KEY`

**Operational assets**
- Application configuration (`.env`).
- SQLite database file (`instance/vendors.db`).
- Outgoing emails containing questionnaire links.

---

### 3. Actors and Roles

**Internal users**
- **Admin**: can manage users (implicitly via first registration), add/edit/delete vendors, send questionnaires, view alerts, run checks, view audit log, export data.
- **Analyst**: can add/edit vendors, send questionnaires, view alerts, run checks, view responses, export data, but not delete vendors or view audit log.
- **Viewer**: (reserved for future use) would have read-only access.

**External users**
- **Vendors**: can only access their own questionnaire link (no authentication, link-based access).

**External services**
- VirusTotal (threat intelligence for domains).
- SendGrid (email transport).

---

### 4. Key Threats

1. **Unauthorized access to vendor data**
   - Guessing or brute forcing user passwords.
   - Session hijacking or cookie theft.

2. **Privilege escalation / unauthorized actions**
   - Non-admin attempting to delete vendors or change critical attributes.
   - Bypassing UI restrictions to call admin-only routes directly.

3. **Injection and input abuse**
   - SQL injection through vendor name/domain/email or questionnaire answers.
   - Malicious content in free-text questionnaire fields.

4. **Cross-Site Request Forgery (CSRF)**
   - Forcing a logged-in user to submit a form (e.g. delete vendor, send questionnaire).

5. **API key leakage and misuse**
   - Exposure of VirusTotal or SendGrid keys (e.g. committing `.env` to version control).
   - Abuse of keys to query VirusTotal or send unauthorized emails.

6. **Data exfiltration or tampering**
   - Unauthorized download of all vendors/alerts (CSV exports).
   - Tampering with risk scores or statuses (e.g. reducing a high-risk vendor to low).

7. **Questionnaire link misuse**
   - Links being forwarded to the wrong party.
   - Automated spam/bot submissions against questionnaire URLs.

8. **Availability issues**
   - Denial-of-service via repeated calls to VirusTotal or heavy operations.
   - Database corruption (e.g. abrupt termination during writes).

---

### 5. Security Controls Implemented

**Authentication and session security**
- Flask-Login with user accounts and hashed passwords (Werkzeug).
- Password policy: minimum 8 characters, must include both letters and numbers.
- Login failure logging via `AuditLog`.

**Authorization / RBAC**
- Simple role-based access control via `role_required` decorator:
  - Admin-only routes: vendor deletion, audit log.
  - Admin + Analyst: add/edit vendors, send questionnaires, run VirusTotal checks, export CSV, view alerts and responses, view vendor summaries.
- This enforces least-privilege for sensitive actions.

**CSRF protection**
- Global CSRF protection using Flask-WTF (`CSRFProtect`).
- All internal forms (login, register, add/edit vendor, delete vendor, mark alert read) include CSRF tokens.
- Questionnaire endpoint is intentionally CSRF-exempt because vendors access it without login; this is documented as a design choice.

**Input handling and validation**
- Domain normalization via `normalize_domain` (extract hostname, lowercased).
- Mandatory fields for vendor creation (`name`, `domain`, `email`); missing fields cause a 400 error.
- `next_review_date` must be in `YYYY-MM-DD` format; invalid values return 400.
- Simple password validation.

**Data segregation and configuration**
- Secrets loaded from environment variables (`.env` for development), not hardcoded in code.
- Default SQLite path is explicit (`instance/vendors.db`), making DB location clear for management and backup.

**Audit logging (governance)**
- `AuditLog` table records:
  - Successful and failed logins.
  - Vendor add/edit/delete actions.
  - Questionnaire creation.
  - Vendor checks.
  - Alert status changes.
- Admin-only `Audit Log` view for oversight.

**Risk monitoring and alerts**
- Periodic/manual VirusTotal domain checks.
- Alerts when domains are flagged as malicious or suspicious.
- Vendor risk summary combining:
  - Inherent risk (criticality + data sensitivity).
  - Threat intel (VirusTotal score).
  - Control maturity (questionnaire score).

**Reporting and export**
- CSV exports for vendors and alerts, only accessible to authenticated admin/analyst roles.

---

### 6. Residual Risks and Limitations

**Web security / application limits**
- No multi-factor authentication (2FA) or account lockout after repeated failures.
- No explicit rate-limiting on login or high-cost operations (e.g. VirusTotal checks).
- No captcha or bot-protection for questionnaire pages.
- Using Flask’s built-in development server (not a hardened production WSGI stack).

**Transport and storage**
- Assumes HTTPS termination is provided by the environment (e.g. reverse proxy), not enforced in the app itself.
- SQLite database and questionnaire responses are stored unencrypted on disk.
- No field-level encryption (e.g. for particularly sensitive questionnaire answers).

**Access control**
- Roles are coarse-grained (admin/analyst) and assigned implicitly at registration time.
- No fine-grained per-vendor access control (all authenticated users of a given role can see all vendors).

**Vendor questionnaire model**
- Questionnaire uses six focused questions mapped to key SIG / NIST CSF domains, but it is still a simplified subset of possible controls.
- Link-based access relies on link secrecy; there is no per-vendor authentication.

**Operational considerations**
- No automated backup/restore strategy for the SQLite database.
- No centralized logging or SIEM integration beyond the local `AuditLog` view.

---

### 7. Future Improvements (Out of Scope for This Prototype)

- Add optional **2FA** and/or SSO integration for internal users.
- Introduce **rate limiting** on login and VirusTotal-check endpoints.
- Harden deployment using a production WSGI server (e.g. gunicorn) behind HTTPS with security headers (HSTS, CSP).
- Encrypt SQLite database file at rest, or migrate to a managed database with encryption and backups.
- Extend questionnaire engine to a configurable question bank mapped to SIG/NIST sections.
- Add optional vendor authentication or signed tokens on questionnaire links.
- Integrate with centralized logging / SIEM for audit log exports.

