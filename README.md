# Vendor Risk Register

[![Checks](https://github.com/dchakazira/tprm-platform/actions/workflows/checks.yml/badge.svg)](https://github.com/dchakazira/tprm-platform/actions/workflows/checks.yml)

A small web app that helps a business decide which outside companies put it most at risk, and what to ask them.

![The vendor list, sorted by risk. A line for each vendor shows risk before and after controls.](docs/images/register.png)

Small businesses hand payroll, payments and customer data to other companies, and often track them in a spreadsheet. This app gives each vendor a score that can be explained in one sentence, and turns weak answers into questions to send back.

I'm Daniel Chakazira. I built the first version as my MS Cybersecurity capstone at Yeshiva University, then [reviewed and rebuilt it](docs/SECURITY_REVIEW.md) with help from AI tools.

## What it does

1. **Records each vendor** with how critical it is and how sensitive its data is.
2. **Sends a six-question security questionnaire** through a private link that works once and expires.
3. **Checks the vendor's domain** with VirusTotal and raises an alert when results get worse.
4. **Scores the risk and shows the working**, with the follow-up questions that matter most.
5. **Keeps an audit log** of sign-ins, changes, exports and questionnaires.

![One vendor's page: the score, how it was worked out, and what to follow up](docs/images/vendor.png)

## Try it

You need Python 3.11 or newer. No accounts or keys are needed: the sample data is invented.

**Windows (PowerShell)**

```powershell
git clone https://github.com/dchakazira/tprm-platform.git
cd tprm-platform
py -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m tprm demo
.venv\Scripts\python -m tprm serve
```

**macOS or Linux**

```bash
git clone https://github.com/dchakazira/tprm-platform.git
cd tprm-platform
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m tprm demo
.venv/bin/python -m tprm serve
```

A warning about `FLASK_SECRET_KEY` is normal here: it means you are signed out when the app restarts.

`demo` prints a password for each of three users: `admin`, `analyst` and `viewer`. Open <http://127.0.0.1:5000> and sign in with one.

Then try this: open **Tollgrove Payments**, press **Send questionnaire**, and open the link in a private window to answer as the vendor. Watch the score change.

## How the score works

> **Risk now = risk before controls, minus credit for good answers, but never below what the domain check found.**

| Step | Rule | Example |
|---|---|---|
| Risk before controls | Criticality and data sensitivity give 20, 40, 60, 80 or 100 | High and High: 100 |
| Credit for controls | A perfect questionnaire removes half, because nobody has verified the answers | 80 of 100 removes 40%: 60 left |
| Domain minimum | Detections set a floor. One scores 40, three score 60, six score 90 | Six detections: 90, whatever the answers say |

No answers means no credit, so "we don't know" never looks safe. [Full method and its limits](docs/RISK_METHOD.md).

Scoring uses fixed rules, not an AI model. The same answers always give the same score, and anyone can check it by hand.

## Security

A tool about security risk should not add one. The main protections:

| Risk | Protection |
|---|---|
| A vendor plants code in an answer | All text is escaped, and the content security policy blocks inline scripts |
| Password guessing | 15-character minimum, a limit on failed sign-ins, no public sign-up |
| Forged requests | Every change needs a POST with a CSRF token, including the public questionnaire |
| Leaked questionnaire links | Links work once, expire after 30 days, and only their hash is stored |
| Staff doing more than they should | Three roles, checked on the server for every route |
| Spreadsheet formula attacks | Exported cells that start like a formula are made harmless |
| Unsafe settings in production | The app refuses to start without a strong key and an https address |

The [threat model](docs/THREAT_MODEL.md) lists what is **not** covered. The [security review](docs/SECURITY_REVIEW.md) shows each problem found in the first version, how it was reproduced, and the test that now guards it.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest
```

The tests use no internet and no real keys. GitHub runs them on Windows and Linux after every change, along with a code check (Ruff), a security scan (Bandit) and a check for known vulnerable packages (pip-audit). It also repeats everything each Monday.

## Settings and commands

Everything works without settings. To turn on email or domain checks, copy `.env.example` to `.env` and fill it in. Never commit `.env`.

| Command | Purpose |
|---|---|
| `python -m tprm create-user NAME --role analyst` | Add a user |
| `python -m tprm reset-password NAME` | Change a password and end that user's sessions |
| `python -m tprm disable-user NAME` | Block a user at once |
| `python -m tprm check-domains` | Check every vendor, at the pace VirusTotal allows |

VirusTotal's free API [may not be used for commercial work](https://docs.virustotal.com/reference/public-vs-premium-api). A business would need a paid plan.

## Limits

- This is a portfolio project. It has not had an independent security test, so don't put real vendor data in it.
- Vendors answer for themselves. The app does not collect or verify evidence.
- Six questions are a first filter, not a full assessment.
- The weights are my judgement. They have not been tested against real breaches.
- There is no multi-factor sign-in, and all staff see all vendors.

## Where things are

| Path | Contents |
|---|---|
| `tprm/scoring.py` | Every scoring rule, with no web or database code |
| `tprm/security.py` | Sign-in limits, roles, input checks, headers, audit log |
| `tprm/views.py` | Web pages |
| `tprm/models.py` | Database tables |
| `tprm/threat_intel.py` | VirusTotal checks and alerts |
| `tests/` | Tests |

## Use of AI tools

I used AI coding help in the original capstone and declared it in the report. For the December 2026 review and rebuild I directed Claude (Anthropic), which wrote most of the new code, tests and documentation.
