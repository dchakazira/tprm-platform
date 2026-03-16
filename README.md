## TPRM Platform (Capstone)

Flask-based third-party risk management (TPRM) demo app that:
- Stores vendors in SQLite
- Pulls basic threat intelligence signals from VirusTotal by vendor domain
- Sends a vendor questionnaire link via SendGrid and computes a simple questionnaire score (six questions, NIST/SIG-aligned)
- Generates alerts when a vendor domain is flagged as suspicious/malicious
- Provides an AI-assisted interpretation layer: questionnaire summary, identified gaps, and a plain-language risk narrative, combined in one view on the Vendor Risk Summary

### Quick start (Windows / PowerShell)

- Create and activate a virtual environment:

```bash
python -m venv venv
.\venv\Scripts\Activate.ps1
```

- Install dependencies:

```bash
pip install -r requirements.txt
```

- Configure secrets:
  - Copy `.env.example` to `.env`
  - Set `FLASK_SECRET_KEY`, `VIRUSTOTAL_API_KEY`, `SENDGRID_API_KEY`, `SENDGRID_FROM_EMAIL`

- Initialize DB (optional; the app also creates tables on startup):

```bash
python create_db.py
python seed_demo_vendors.py
```

- If you have an existing database from before the AI features were added, run the one-off schema upgrade:

```bash
.\venv\Scripts\python.exe upgrade_db_ai_fields.py
```

- Run the app:

```bash
python app.py
```

Then open `http://127.0.0.1:5000`.

### Running tests

With the virtual environment activated and dependencies installed:

```bash
pytest
```

This runs a small test suite that validates the questionnaire scoring and basic risk model behaviour.

### Security notes (for sharing the capstone)

- **Do not commit `.env`** or any API keys.
- **Do not use `FLASK_DEBUG=1` in production**.
