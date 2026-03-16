## Sample Vendors Used for Testing

This project uses a small, synthetic portfolio of vendors to test and demonstrate the platform. The examples are designed to resemble realistic third‑party relationships commonly found in small and medium‑sized businesses (SMBs), and to exercise different combinations of criticality, data sensitivity, and regulatory impact.

### 1. Vendor Portfolio Overview

| Name               | Role / Service                    | Criticality | Data Sensitivity | Handles Personal Data | Regulatory Impact         |
|--------------------|-----------------------------------|------------:|-----------------:|------------------------|---------------------------|
| Safe Office Supplies | Office supplies & consumables   | Low         | Low              | No                     | None                      |
| CloudStorage Pro   | Cloud storage / backup            | High        | High             | Yes                    | GDPR                      |
| PayQuick Solutions | Payment gateway / processor       | High        | High             | Yes                    | PCI‑DSS, GDPR             |
| HRPeople Ltd       | HR and payroll services           | Medium      | High             | Yes                    | GDPR                      |
| MarketPro Agency   | Digital marketing agency          | Medium      | Medium           | Yes                    | GDPR (marketing consents) |
| ITGuard Support    | Managed IT / MSP                  | High        | High             | Yes                    | GDPR                      |

These entries are seeded into the database by `seed_demo_vendors.py` and can be used consistently during testing and demonstration.

### 2. Justification of Each Sample Vendor

#### 2.1 Safe Office Supplies

- **Role:** Provides office supplies and consumables (e.g., paper, toner, stationery).
- **Data processed:** Primarily purchase orders and business contact details; no direct processing of customer or employee personal data beyond basic business‑to‑business billing information.
- **Risk rationale:**
  - **Criticality:** Low – operations can continue for a time even if the vendor is unavailable; alternatives are easy to find.
  - **Data sensitivity:** Low – data relates mainly to commodity purchasing.
  - **Handles personal data:** No – for the purposes of this model, data is treated as low‑impact business information.
  - **Regulatory impact:** None – little or no exposure to regulations such as GDPR or PCI‑DSS via this relationship.

#### 2.2 CloudStorage Pro

- **Role:** Provides cloud storage and backup services for corporate documents and application data.
- **Data processed:** Potentially includes sensitive internal documents and customer information stored or backed up in the cloud.
- **Risk rationale:**
  - **Criticality:** High – loss of access or corruption could significantly impact business operations and recovery.
  - **Data sensitivity:** High – may include confidential and personal data.
  - **Handles personal data:** Yes – backup datasets often include files or databases containing personal information.
  - **Regulatory impact:** GDPR – if personal data of EU/UK residents is stored or processed, GDPR applies to security and breach notification obligations.

#### 2.3 PayQuick Solutions

- **Role:** Acts as a payment gateway / processor for online or point‑of‑sale transactions.
- **Data processed:** Payment card details (or tokenised equivalents), transaction metadata, and potentially limited customer information.
- **Risk rationale:**
  - **Criticality:** High – unavailability or compromise directly affects revenue collection and customer trust.
  - **Data sensitivity:** High – payment data is among the most sensitive categories of information.
  - **Handles personal data:** Yes – combines payment and identifying data at least at the transactional level.
  - **Regulatory impact:** PCI‑DSS and GDPR – card processing is governed by the Payment Card Industry Data Security Standard, and associated personal data is in scope of GDPR.

#### 2.4 HRPeople Ltd

- **Role:** Provides outsourced HR and payroll services.
- **Data processed:** Employee records, salary information, tax details, and other HR‑related personal data.
- **Risk rationale:**
  - **Criticality:** Medium – payroll and HR operations are important but can tolerate short disruptions with manual workarounds.
  - **Data sensitivity:** High – stores highly sensitive personal and financial information about employees.
  - **Handles personal data:** Yes – core business function involves processing personal data.
  - **Regulatory impact:** GDPR – extensive processing of personal and potentially special category data (e.g. health information, union membership) triggers strict data protection obligations.

#### 2.5 MarketPro Agency

- **Role:** Digital marketing agency handling campaigns, email marketing, and analytics.
- **Data processed:** Customer contact details, marketing preferences, and engagement data.
- **Risk rationale:**
  - **Criticality:** Medium – marketing activities are important for growth but are less critical for immediate operations than payments or backups.
  - **Data sensitivity:** Medium – data includes personal contact details and behavioural information, but typically not highly sensitive categories.
  - **Handles personal data:** Yes – maintains mailing lists and customer engagement profiles.
  - **Regulatory impact:** GDPR (marketing consents) – lawful basis and consent management are central concerns.

#### 2.6 ITGuard Support

- **Role:** Managed service provider (MSP) offering IT support, patching, and infrastructure management.
- **Data processed:** Administrative access to systems, logs, and potentially stored data; may indirectly access many other systems and data types.
- **Risk rationale:**
  - **Criticality:** High – an MSP often has privileged access; failure or compromise can affect almost all IT operations.
  - **Data sensitivity:** High – although they may not store copies of all data, their access rights give them potential visibility into sensitive systems and information.
  - **Handles personal data:** Yes – through administrative access to systems containing personal and business data.
  - **Regulatory impact:** GDPR – as a processor or sub‑processor with broad system access, MSPs are commonly in scope of data protection obligations.

### 3. Use in Testing and Evaluation

These sample vendors are used to:

- Demonstrate how the platform:
  - Captures **criticality**, **data sensitivity**, **personal data handling**, and **regulatory impact**.
  - Computes different inherent and residual risk scores.
  - Highlights “attention needed” vendors (high‑risk and active/under review).
- Provide a consistent basis for:
  - Screenshots and walkthroughs in the capstone report.
  - Discussion of different risk profiles (e.g. low‑risk commodity vendor vs high‑risk payment processor).

In the written submission, this file can be referenced in the Testing and Evaluation sections as the definition of the synthetic test dataset.

