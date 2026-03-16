## Quick Start Guide – TPRM Platform

This guide explains how to set up and use the Third‑Party Risk Management (TPRM) platform for your capstone demo.

It assumes a Windows environment and basic familiarity with Python and PowerShell.

---

### 1. Prerequisites

- Windows 10 or later
- Python 3.12 (or compatible 3.x)
- Internet access (for VirusTotal and SendGrid integration)

---

### 2. Installation (one-time)

Open **PowerShell** and run:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
python -m venv venv
.\venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

---

### 3. Configure Secrets

1. Copy the example environment file:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
Copy-Item .env.example .env
```

2. Open `.env` in a text editor and set:

- `FLASK_SECRET_KEY` – a long random string (e.g. generated via an online UUID or secrets generator).
- `VIRUSTOTAL_API_KEY` – your VirusTotal API key.
- `SENDGRID_API_KEY` – your SendGrid API key.
- `SENDGRID_FROM_EMAIL` – the verified sender address in SendGrid.

> For capstone submission, ensure `.env` is **never** committed or shared.

---

### 4. Create and Seed the Database

With the virtual environment activated:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
python create_db.py
python seed_demo_vendors.py
```

You should see confirmation messages that tables were created and demo vendors added.

If you ever change the database schema and want a fresh start:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
del .\instance\vendors.db
python create_db.py
python seed_demo_vendors.py
```

If you already have a database and have just pulled updates that add the AI features (questionnaire summary and risk narrative), run the one-off schema upgrade so the new columns exist:

```powershell
.\venv\Scripts\python.exe upgrade_db_ai_fields.py
```

---

### 5. Run the Application

Start the Flask app:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
python app.py
```

Leave this window open. Then browse to:

```text
http://127.0.0.1:5000
```

On first use:
- Click **Register** to create the first account – this user automatically becomes **admin**.
- Log in with that account to access the dashboard.

---

### 6. Using the Dashboard

**Main actions available to admin/analyst users:**

- **Add New Vendor**
  - Fill in: name, domain, email, category, criticality, data sensitivity, status.
  - When you save, the app:
    - Looks up the domain in VirusTotal.
    - Computes inherent risk (based on criticality and data sensitivity).
    - Computes a conservative residual risk score.

- **Check All Vendors Now**
  - Re-queries VirusTotal for each vendor domain.
  - Updates risk scores and creates alerts for malicious/suspicious findings.

- **Send Questionnaire**
  - Sends a link via email using SendGrid.
  - Vendor completes six security questions (certifications, encryption, breaches, access control, incident response, business continuity).
  - The platform computes a questionnaire score and updates control maturity / residual risk.

- **Vendor Risk Summary**
  - Click a vendor name in the table.
  - Shows:
    - Context (criticality, data sensitivity, status, next review date).
    - Inherent risk, threat intel (VirusTotal), control maturity, and residual risk (with NIST tier label).
    - Latest questionnaire responses (raw Q&A and score).
    - **Questionnaire & AI-Assisted Interpretation:** a single **AI-Assisted View** block where you can generate (or view) an AI summary of the questionnaire, AI-identified gaps, and a plain-language risk narrative that ties together context, threat intel, questionnaire, alerts, and residual risk.
    - NIST CSF mapping explanation for this vendor.

- **Alerts**
  - Click the bell icon to see alerts.
  - Mark alerts as read once investigated.

- **Audit Log (admin only)**
  - Shows key actions: logins, vendor changes, checks, questionnaire creation, alert changes.

- **CSV Exports**
  - Use the **Export Vendors (CSV)** and **Export Alerts (CSV)** buttons to download data for analysis in Excel or Power BI.

---

### 7. Running Automated Tests

With your virtual environment still active:

```powershell
cd C:\Users\<your-username>\Desktop\tprm-platform
pytest
```

This executes a small test suite that verifies:

- Questionnaire scoring behaves as expected for strong vs weak control answers.
- The risk model honours the stored residual risk.

You can reference this in your capstone as evidence of basic automated testing.

---

### 8. Presenting to Your Professor

During the demo, a simple narrative is:

1. **Context & Goal** – “This is a lightweight third‑party risk monitoring tool for SMBs, aligned with NIST CSF and informed by the Shared Assessments SIG.”
2. **Walkthrough**
   - Log in, show the dashboard and NIST tiers.
   - Add a vendor and run “Check All Vendors Now”.
   - Send a questionnaire, complete it in a separate browser tab, and refresh the dashboard / vendor summary.
   - On the Vendor Risk Summary, show the AI-Assisted View: generate the questionnaire summary and risk narrative.
   - Show alerts, audit log, and CSV export.
3. **Security & Governance**
   - Briefly reference `THREAT_MODEL.md` (threats and controls).
   - Mention RBAC, CSRF, password policy, audit logging, and env-based secrets.
4. **Limitations & Future Work**
   - Call out items such as lack of 2FA, no encryption at rest, and simple questionnaire model.
   - Explain how these could be extended in a production version.

