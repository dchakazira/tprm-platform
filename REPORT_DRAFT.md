## A Lightweight Third‑Party Risk Monitoring Platform for Small and Medium‑Sized Businesses

### 1. Introduction

The increasing dependence of small and medium‑sized businesses (SMBs) on cloud services and outsourced providers has amplified the importance of third‑party risk management (TPRM). Even where core infrastructure is internally managed, key business functions such as payments, customer relationship management, data backup, and marketing are commonly delivered by external vendors. While large enterprises may operate formalised vendor risk programmes backed by dedicated governance, risk and compliance (GRC) teams, SMBs often rely on informal processes such as spreadsheets, ad‑hoc questionnaires, and personal trust relationships.

This creates a gap between the level of risk exposure and the maturity of the control environment. Regulatory expectations—such as those found in financial services, healthcare, and data protection regimes—are gradually extending to smaller organisations, increasing the need for systematic and demonstrable third‑party oversight. At the same time, SMBs typically lack the budget, staff capacity, and tooling to adopt heavyweight enterprise GRC platforms.

The aim of this capstone project is to design and implement a lightweight, web‑based TPRM platform tailored to the constraints of SMBs while still aligning with recognised cybersecurity frameworks. The core objectives are:

- To provide a simple but structured way to **register and categorise vendors**, including business criticality and data sensitivity.
- To integrate **external threat intelligence** via VirusTotal in order to continuously monitor vendor domains for malicious or suspicious activity.
- To collect **security control evidence** through a short, framework‑aligned questionnaire delivered directly to vendors.
- To compute a **composite risk view** that combines inherent risk, threat intelligence, and control maturity, mapped to the tiers of the NIST Cybersecurity Framework (CSF).
- To embed basic **governance features**, including role‑based access control (RBAC), audit logging, and data export for reporting.

The remainder of this document describes the frameworks that inform the design, the system architecture and data model, the questionnaire design and scoring approach, the security and threat model, and an evaluation of the prototype against its objectives.

---

### 2. Background and Frameworks

#### 2.1 Third‑Party Risk Management

Third‑party risk management refers to the identification, assessment, monitoring, and mitigation of risks arising from an organisation’s reliance on external suppliers and service providers. These risks include confidentiality, integrity, and availability threats to data and systems, as well as compliance, reputational and operational risks. Industry guidance increasingly emphasises the need for continuous monitoring rather than purely periodic assessments, as the risk posture of vendors can change rapidly due to compromises, vulnerabilities, or organisational changes.

In practice, SMBs tend to implement TPRM in a pragmatic and lightweight way. Typical tools include spreadsheets, email‑based questionnaires, and occasional ad‑hoc checks (e.g. searching for known breaches). This project seeks to enhance that baseline by automating parts of the data collection and monitoring process while keeping complexity low.

#### 2.2 NIST Cybersecurity Framework

The NIST Cybersecurity Framework (CSF) is a widely adopted reference framework for managing and reducing cybersecurity risk (NIST, 2018). It is structured around five core functions:

- **Identify (ID):** understanding organisational context, assets, and risk.
- **Protect (PR):** safeguards to limit the impact of potential events.
- **Detect (DE):** activities to identify the occurrence of a cybersecurity event.
- **Respond (RS):** actions taken after a detected event.
- **Recover (RC):** activities to restore capabilities and services.

In addition, NIST CSF defines implementation tiers (Partial, Risk Informed, Repeatable, Adaptive) that describe the maturity of an organisation’s risk management practices. In this project, vendors are assigned a **residual risk score** from 0–100, which is then mapped to these tiers. This mapping is not intended to be a formal certification, but rather a heuristic indicator that is meaningful and interpretable for non‑specialist SMB stakeholders.

The platform explicitly touches several NIST CSF categories, including:

- **ID.AM / ID.RA / ID.GV** – asset management, risk assessment, and governance applied to external vendors.
- **PR.AC / PR.DS / PR.IP** – access control, data security, and protective processes reflected in questionnaire responses.
- **DE.CM** – security continuous monitoring via VirusTotal queries and alerts.
- **RS.RP / RS.AN / RS.IM** – incident response planning and analysis.
- **RC** – high‑level business continuity and recovery considerations.

#### 2.3 Shared Assessments SIG

The Shared Assessments Standardized Information Gathering (SIG) questionnaire is a widely‑used tool for assessing third‑party security and privacy controls across a large number of domains. It is designed to be comprehensive and is often used in regulated sectors and by large enterprises.

For this project, the SIG is used as an **inspirational reference** rather than adopted in full. Implementing a full SIG questionnaire would be disproportionate for a small, proof‑of‑concept platform targeted at SMBs. Instead, a subset of key control domains—governance, encryption, incident response, access control, and continuity—are distilled into six focused questions. This maintains conceptual alignment with SIG while preserving usability and simplicity for both the SMB and its vendors.

#### 2.4 Related Work on Third‑Party Cyber Risk and SMEs

Recent research reinforces the practical relevance of this problem space. A 2024 qualitative study on supply chain cybersecurity and small and medium‑sized enterprises (SMEs) highlights that SMEs often struggle to apply third‑party risk assessment methods that were originally designed for large organisations, and primarily rely on questionnaires, certifications, external ratings, and occasional technical testing (Supply Chain Cybersecurity and SMEs, 2024). Other work comparing non‑intrusive cyber risk scoring services shows that external security scores do not always converge, underscoring the need to combine automated indicators with structured internal assessment (Cyber Third‑Party Risk Management, 2021). Further studies emphasise the importance of risk attributes such as data privacy, cybersecurity maturity, and regulatory obligations when classifying vendors (Impact of Risk Attributes on Vendor Risk Assessment, 2024).

This prototype can be seen as a lightweight operationalisation of those ideas for SMBs: it combines an external signal (VirusTotal), a structured but short questionnaire, and explicit modelling of criticality, data sensitivity, and regulatory impact.

---

### 3. System Design and Architecture

#### 3.1 High‑Level Architecture

The platform is implemented as a **Flask** web application in Python. It follows a typical three‑tier architecture:

- **Presentation layer:** HTML templates rendered by Flask using Jinja2. Users interact through a browser.
- **Application layer:** Flask routes implement business logic, authentication and authorisation, risk scoring, and integration with external services.
- **Data layer:** A **SQLite** database stores users, vendors, questionnaires, alerts, and audit logs. For development, SQLite provides a simple, file‑based store that matches SMB needs in a small‑scale deployment.

Two external services are integrated:

- **VirusTotal API:** queried for each vendor domain to obtain a simple threat classification (malicious, suspicious, harmless), which is translated into a threat‑intelligence risk score.
- **SendGrid API:** used to send questionnaire links to vendor contacts.

Environment configuration (including API keys and Flask secret keys) is handled via a `.env` file loaded with `python-dotenv` for local development, but is intended to be set using environment variables in production.

**Figure 1 – High‑level architecture (conceptual)**

```text
 [Browser (Admin/Analyst)]        [Browser (Vendor)]
              |                               |
              | HTTP(S)                       | Questionnaire link
              v                               v
          [Flask App / TPRM Platform]  <----> [Questionnaire Form]
                     |
     ----------------------------------
     |                |              |
 [SQLite DB]    [VirusTotal API]  [SendGrid API]
 (Vendors,      (domain           (email delivery
  Qnrs, Alerts,  reputation)       of links)
  Audit Log)
```

This diagram is intended for presentation use and may be rendered as a nicer graphic in the final report slides.

#### 3.2 Data Model

The core SQLAlchemy models are:

- **User**
  - `id, username, password_hash, role`
  - Roles:
    - **admin** – full privileges including deletion of vendors and access to the audit log.
    - **analyst** – can create/edit vendors, send questionnaires, run checks, view reports, and export data.
  - Passwords are hashed using Werkzeug’s password hashing utilities.

- **Vendor**
  - `id, name, domain, email, category`
  - GRC context fields:
    - `criticality` (Low/Medium/High)
    - `data_sensitivity` (Low/Medium/High)
    - `status` (Onboarding/Active/Under Review/Offboarded)
    - `next_review_date`
  - Risk scores:
    - `risk_score` (VirusTotal‑based threat score)
    - `inherent_risk` (derived from criticality and data sensitivity)
    - `control_maturity_score` (0–100, from questionnaire)
    - `residual_risk` (final risk, 0–100)

- **Questionnaire**
  - `id, vendor_id, unique_link, sent_date, response_date, status`
  - Six free‑text answer fields:
    - `q1_certifications` – governance & certifications.
    - `q2_encryption` – encryption of data in transit and at rest.
    - `q3_breaches` – breach history over the last two years.
    - `q4_access_control` – access control and least privilege.
    - `q5_incident_response` – incident response planning and testing.
    - `q6_business_continuity` – backups and business continuity / disaster recovery.
  - `q_score` – integer control maturity score (0–100).

- **Alert**
  - `id, vendor_id, alert_type, message, created_at, is_read`
  - Captures when VirusTotal identifies a vendor domain as malicious or suspicious.

- **AuditLog**
  - `id, user_id, vendor_id, action, details, created_at`
  - Records key governance events such as logins, vendor changes, questionnaires, and checks.

#### 3.3 Risk Model

The risk model is deliberately simple so that it can be easily explained in an SMB context:

1. **Inherent risk** is calculated from vendor criticality and data sensitivity:
   - Each dimension (criticality and data sensitivity) is mapped to a numeric score (Low = 1, Medium = 2, High = 3).
   - These are summed and multiplied by a factor to give a value between 0 and 100, capped at 100.

2. **VirusTotal risk score** is derived from the number of malicious and suspicious detections reported for the vendor’s domain:
   - Malicious detections → high score (e.g. 80).
   - Suspicious only → medium score (e.g. 50).
   - Clean → low score (e.g. 10).

3. **Control maturity score** (0–100, higher is better) is computed from the six questionnaire answers (see Section 4). This is converted into a **control risk** measure by taking \(100 - \text{score}\).

4. **Residual risk** is defined as:

\[
\text{Residual Risk} = \max(\text{Inherent Risk}, \text{VirusTotal Risk}, 100 - \text{Control Maturity})
\]

The `max` operator enforces a conservative stance: if any dimension indicates high risk (e.g. highly critical vendor, poor controls, or malicious domain), the final residual risk reflects that. This aligns with the idea that the weakest link in a chain can determine the overall exposure.

Finally, residual risk is mapped to NIST CSF‑inspired tiers:

- **0–20:** Low – Partial.
- **21–50:** Medium – Risk Informed.
- **51–80:** High – Repeatable.
- **81–100:** Critical – Adaptive.

These labels are displayed on the dashboard and on the vendor risk summary page.

**Table 1 – Summary of risk model components**

| Component          | Source of data                          | Interpretation                                  |
|--------------------|------------------------------------------|-------------------------------------------------|
| Inherent risk      | Criticality + data sensitivity (vendor) | Baseline exposure from business context         |
| VirusTotal risk    | External threat intelligence (domain)   | Current external compromise / malicious signal  |
| Control maturity   | Six‑question questionnaire (0–100)      | Strength of implemented security controls       |
| Residual risk      | Max of the above (with 100 − maturity)  | Conservative overall risk used for tier mapping |

---

### 4. Questionnaire Design and Framework Alignment

The questionnaire is the primary mechanism for capturing qualitative information about a vendor’s security posture. To balance usability and coverage, six questions were chosen, each mapped to relevant NIST CSF categories and SIG domains:

1. **Certifications and Governance**
   - *Question:* “Does your company have any security certifications (e.g., ISO 27001, SOC 2)?”
   - *Purpose:* Assesses the extent to which the vendor has formalised its security management system.
   - *Framework alignment:* NIST **ID.GV** (Governance) and **ID.RA** (Risk Assessment); SIG Information Security Governance.

2. **Encryption of Data in Transit and at Rest**
   - *Question:* “Do you encrypt sensitive data both in transit and at rest?”
   - *Purpose:* Evaluates fundamental data protection controls, including use of AES and TLS.
   - *Framework alignment:* NIST **PR.DS** (Data Security); SIG Data Protection.

3. **Breach History**
   - *Question:* “Have you experienced any security breaches in the last 2 years?”
   - *Purpose:* Identifies recent incidents and may indicate weaknesses in controls or detection.
   - *Framework alignment:* NIST **DE.AE** (Anomalies and Events) and **RS.AN** (Analysis); SIG Incident Management.

4. **Access Control and Least Privilege**
   - *Question:* “Do you enforce role‑based access control and least privilege for users and administrators?”
   - *Purpose:* Assesses identity and access management maturity.
   - *Framework alignment:* NIST **PR.AC** (Access Control); SIG Access Control.

5. **Incident Response Planning and Testing**
   - *Question:* “Do you maintain and test a documented incident response plan (e.g., tabletop exercises)?”
   - *Purpose:* Evaluates the existence and operationalisation of incident response processes.
   - *Framework alignment:* NIST **RS.RP** (Response Planning) and **RS.IM** (Improvements); SIG Incident Management.

6. **Backups and Business Continuity / Disaster Recovery**
   - *Question:* “Do you have regular, tested backups and a business continuity / disaster recovery plan?”
   - *Purpose:* Checks for resilience and recovery capabilities.
   - *Framework alignment:* NIST **PR.PT** (Protective Technology) and **RC** (Recover); SIG Business Continuity and Resilience.

#### 4.1 Scoring Approach

The platform implements a simple rule‑based scoring function. Each answer is converted to lower‑case text and searched for indicative keywords:

- Strong positive signals, such as explicit references to ISO 27001/SOC 2, AES/TLS, RBAC, tested incident response, and tested backups, receive higher point increments (e.g. +20).
- Weaker positive answers (e.g. “yes” without further detail) receive moderate increments (e.g. +15).
- Negative answers (“no”) often add no points, and for some questions subtract points (e.g. no encryption, multiple breaches).
- Unclear or partial answers receive small default increments, reflecting uncertainty.

Points from all six questions are summed and clamped between 0 and 100. The resulting value is stored as `q_score` (control maturity score). This provides a simple, interpretable metric that can be explained to non‑specialists: higher values indicate stronger control maturity across a representative set of domains.

**Table 2 – Questionnaire questions and framework mapping (overview)**

| Q# | Topic                            | NIST CSF categories (examples)      | SIG domain (high‑level)            |
|----|----------------------------------|-------------------------------------|------------------------------------|
| 1  | Certifications / governance      | ID.GV, ID.RA                        | Information Security Governance    |
| 2  | Encryption in transit and at rest| PR.DS                               | Data Protection                    |
| 3  | Breach history                   | DE.AE, RS.AN                        | Incident Management                |
| 4  | Access control / least privilege | PR.AC                               | Access Control                     |
| 5  | Incident response planning/tests | RS.RP, RS.IM                        | Incident Management                |
| 6  | Backups / continuity / DR        | PR.PT, RC                           | Business Continuity & Resilience   |

---

### 5. Implementation and Features

This section briefly describes the main functional components visible to users.

#### 5.1 Authentication and Roles

- User registration and login are implemented using **Flask‑Login**.
- A basic **password policy** is enforced (minimum length of 8 characters and a requirement for both letters and numbers).
- The first registered user is automatically assigned the **admin** role; subsequent users default to **analyst**.
- A `role_required` decorator ensures that:
  - Only admins can delete vendors and view the audit log.
  - Admins and analysts can manage vendors, send questionnaires, run checks, view responses, export CSV data, and view vendor risk summaries.

#### 5.2 Vendor Management and Dashboard

The main dashboard presents:

- A form to **add new vendors**, capturing name, domain, email, category, criticality, data sensitivity, and status.
- A table listing all vendors, showing:
  - Core details and GRC fields.
  - NIST‑inspired tier badge for residual risk.
  - Current VirusTotal risk score.
  - Questionnaire status and access to responses.
  - Links to edit, delete (admin only), and open the **Vendor Risk Summary** page.

The Vendor Risk Summary view consolidates:

- Contextual information (criticality, data sensitivity, status, next review date).
- Inherent risk, VirusTotal score, control maturity score, and residual risk (with NIST tier mapping).
- Latest questionnaire answers across all six domains.
- A short explanation of how this evidence maps to NIST CSF functions.

#### 5.3 VirusTotal Integration and Alerts

When a vendor is added or when the “Check All Vendors Now” action is used, the system:

- Calls the VirusTotal API for each vendor domain.
- Updates `risk_score` according to the number of malicious and suspicious detections.
- Creates **alerts** for vendors with malicious or suspicious classifications. Alerts are displayed in an Alerts view and can be marked as read once investigated.

This provides a form of **continuous monitoring** (NIST DE.CM) that supplements the periodic questionnaire.

#### 5.4 Questionnaire Delivery and Responses

For each vendor, an authenticated user can send a questionnaire:

- A unique URL token is generated and stored as `unique_link`.
- A SendGrid email is sent to the vendor contact, containing a secure link to the questionnaire form.
- Vendors complete the six free‑text questions without needing an internal account.
- Upon submission:
  - The six answers are stored in the database.
  - The control maturity score is computed using `calculate_questionnaire_score`.
  - The questionnaire status is set to “completed” and time‑stamped.
  - The vendor’s risks are recomputed to include this evidence.

Internal users can view responses through a dedicated page and through the Vendor Risk Summary view.

#### 5.5 Audit Logging and CSV Export

All significant actions are recorded in an **AuditLog** table. An admin‑only Audit Log page displays entries such as:

- Successful and failed logins.
- Vendor additions, edits, and deletions.
- Questionnaire creation.
- Vendor checks and alert state changes.

In addition, two CSV export endpoints provide:

- **Vendors export:** includes identifiers, GRC fields, all risk scores, and next review dates.
- **Alerts export:** includes alert metadata and vendor associations.

These exports are intended to facilitate further analysis in tools such as Excel or Power BI and provide evidence for audits or reporting.

---

### 6. Security and Threat Model

The security design is documented in detail in `THREAT_MODEL.md`. Key points are summarised here.

#### 6.1 Assets and Threats

Critical assets include vendor records, questionnaire responses, API keys, user accounts, and audit logs. Major threat categories are:

- **Confidentiality breaches** – unauthorised access to vendor or questionnaire data.
- **Integrity violations** – tampering with risk scores, statuses, or audit trails.
- **Availability issues** – denial‑of‑service via repeated expensive operations.
- **Abuse of trust** – misuse of questionnaire links, phishing using the platform as a pretext.
- **Credential and key compromise** – theft of user passwords or API keys.

#### 6.2 Controls

Controls implemented include:

- **Authentication & RBAC** – session management via Flask‑Login; roles enforced via decorators; only appropriately privileged users can perform critical actions.
- **CSRF protection** – Flask‑WTF CSRF tokens on all internal forms; questionnaire form is explicitly CSRF‑exempt by design due to unauthenticated vendor access.
- **Input validation** – domain normalisation, required fields, date format checks.
- **Secret management** – environment variables for API keys and Flask secret key.
- **Audit logging** – persistent recording of high‑value operations for governance and forensics.
- **Principle of least privilege** – coarse but meaningful separation between admin and analyst roles.
- **External risk monitoring** – regular VirusTotal checks and associated alerts.

#### 6.3 Residual Risk and Limitations

The prototype does not implement multi‑factor authentication, rate limiting, encryption at rest, or an advanced question bank. Questionnaire links rely on secrecy and could, in theory, be forwarded to unauthorised recipients. Nevertheless, the combination of framework alignment, minimal but meaningful controls, and transparent documentation of limitations is appropriate for a proof‑of‑concept capstone project.

#### 6.4 AI‑Assisted Interpretation of Risk

To keep the design accessible for SMBs while still engaging with emerging AI technologies, the platform includes a lightweight “AI‑assisted” interpretation layer over the existing risk model rather than a separate, opaque scoring mechanism. Two features are implemented and presented together:

- **Questionnaire analysis assistant:** After a vendor completes the six‑question security questionnaire, the platform derives an “AI‑style” summary and a short list of notable gaps or concerns from the raw free‑text answers and the calculated control‑maturity score. Importantly, this does **not** change the questionnaire structure or scoring logic; it simply provides a human‑readable synthesis so that analysts can more quickly understand “what the vendor said” and where follow‑up may be required.
- **Narrative vendor risk summary:** When an analyst views the Vendor Risk Summary for a given vendor, the system can generate a concise narrative that explains, in plain language, how inherent risk (criticality and data sensitivity), external threat intelligence (VirusTotal), questionnaire‑derived control maturity, open alerts, and the overall residual risk fit together. This narrative is explicitly grounded in the same data already visible in the dashboard, including the AI‑assisted questionnaire summary where available, which helps ensure interpretability and auditability.

Both outputs are shown in a single **“AI‑Assisted View”** block within the **“Questionnaire & AI‑Assisted Interpretation”** section of the Vendor Risk Summary, so analysts see one coherent story (summary, gaps, and narrative) without duplication. In the current prototype these behaviours are implemented using deterministic, rule‑based logic that mimics the output of a simple AI assistant instead of calling an external large language model. This design choice avoids introducing additional privacy and dependency risks while still demonstrating how AI‑mediated summarisation and explanation can make risk information more usable for non‑specialist stakeholders. In a production deployment, the same prompts and data flows could be mapped onto a vetted LLM service, subject to appropriate governance, data‑handling controls, and validation.

---

### 7. Testing and Validation

Testing was carried out at two levels.

- **Manual testing** covered key end‑to‑end workflows:
  - User registration, login, and role assignment.
  - Creating, editing, and deleting vendors based on the synthetic portfolio defined in `SAMPLE_VENDORS.md` (office supplies, cloud storage, payments, HR/payroll, marketing, MSP).
  - Running VirusTotal checks and verifying alerts.
  - Sending, completing, and reviewing questionnaires.
  - Generating and viewing the AI‑assisted questionnaire summary and risk narrative in the Vendor Risk Summary (combined “AI‑Assisted View”).
  - Viewing the Vendor Risk Summary, Audit Log, and CSV exports.

- **Automated testing** uses pytest to verify:
  - That the questionnaire scoring function produces high scores for strong control answers and low scores for weak ones.
  - That the risk model correctly prefers stored residual risk over raw VirusTotal scores when appropriate.

While not exhaustive, these tests demonstrate that the key risk‑related logic behaves as expected and provide a foundation for future regression testing.

---

### 8. Evaluation

The prototype meets its primary objective of providing a **lightweight but structured** TPRM capability for SMBs that is aligned with established frameworks. It offers clear improvements over unstructured spreadsheet‑based approaches by:

- Providing a centralised and consistent view of vendors, their criticality, and data sensitivity.
- Integrating external threat intelligence in a simple but actionable way.
- Capturing control evidence through a concise questionnaire touching governance, protection, detection, response, and recovery.
- Producing interpretable risk tiers that can be explained using NIST CSF language.
- Offering an AI‑assisted interpretation layer (questionnaire summary, identified gaps, and plain‑language risk narrative) presented in a single combined view to improve usability for analysts and stakeholders.
- Embedding governance mechanisms such as RBAC, audit logging, and evidence export.

At the same time, it remains deliberately modest in scope, avoiding the complexity of full enterprise GRC tools. This is appropriate for the target SMB context and for a master’s capstone project focused on linking governance, risk, and compliance concepts to a working technical implementation.

---

### 9. Conclusion

This project has demonstrated how a small, focused web application can bring key elements of TPRM and cybersecurity governance within reach of small and medium‑sized businesses. By aligning with frameworks such as NIST CSF and the Shared Assessments SIG, the platform provides a conceptual bridge between high‑level best practices and practical controls that can be implemented with limited resources.

From a learning perspective, the work has required integrating technical skills (web development, APIs, authentication, and data modelling) with GRC disciplines (framework mapping, risk modelling, threat analysis, and control selection). The outcome is a prototype that is transparent about its capabilities and limitations, and that can serve both as a teaching tool and as a starting point for more mature TPRM implementations.

---

### References

- National Institute of Standards and Technology (NIST). (2018). *Framework for Improving Critical Infrastructure Cybersecurity, Version 1.1*. NIST.
- NIST. (2022). *NIST Cybersecurity Framework* [Online]. Available at: https://www.nist.gov/cyberframework.
- Shared Assessments. (2024). *Standardized Information Gathering (SIG) Questionnaire* [Online]. Available from the Shared Assessments programme.
- OWASP Foundation. (2024). *OWASP Top Ten Web Application Security Risks* [Online]. Available at: https://owasp.org/www-project-top-ten/.
 - *Supply Chain Cybersecurity and Small and Medium‑Sized Enterprises (SMEs): Exploring Shortcomings in Third Party Risk Management of SMEs* (2024). University of Hawaiʻi at Mānoa.
 - *Cyber Third‑Party Risk Management: A Comparison of Non‑Intrusive Risk Scoring Reports* (2021). *Electronics*, 10(9), 1168.
 - *Impact of Risk Attributes on Vendor Risk Assessment and Classification* (2024). SSRN Working Paper.


