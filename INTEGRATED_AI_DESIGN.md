# Integrated AI Design: Questionnaire Analysis + Risk Narrative

This document describes how **Option 1** (AI-assisted questionnaire analysis) and **Option 2** (natural-language risk narrative per vendor) are combined so that:

- The **questionnaire structure stays unchanged** and remains the single source of control-maturity evidence.
- Both AI features are **connected in a meaningful way** and deliver **real value** to the end user.
- All components form one coherent story: questionnaire → AI summary → risk narrative.

---

## 1. Questionnaire: No Structural Change

**Current questionnaire (unchanged):**

- Same **6 questions** (certifications, encryption, breaches, access control, incident response, business continuity).
- Same **free-text answers** stored in `Questionnaire.q1_certifications` … `q6_business_continuity`.
- Same **scoring** via `calculate_questionnaire_score()` → `q_score` (0–100).
- Same **flow**: vendor receives link → fills form → submit → answers and score saved → `vendor.recompute_risks()`.

**What we add (data only, no new questions):**

- On the **Questionnaire** model we add optional fields populated *after* submission:
  - `ai_summary` (Text): 2–3 sentence executive summary of the vendor’s responses.
  - `ai_red_flags` (Text): short list of notable gaps, inconsistencies, or concerns.
  - `ai_analyzed_at` (DateTime, nullable): when the AI analysis was run.

Vendors never see these fields; they only complete the same 6 questions. The questionnaire remains the single source of control evidence; the AI **interprets** that evidence, it does not replace or change it.

---

## 2. How the Two AI Features Connect

### Option 1: AI-Assisted Questionnaire Analysis

- **Input:** The six questionnaire answers (q1–q6) for a **completed** questionnaire.
- **Process:** A rule-based analysis (see `ai_analysis.analyze_questionnaire`) that:
  - Produces a short **AI summary** (what the vendor said in plain language).
  - Extracts **notable points / red flags** (gaps, missing controls, concerning answers).
- **Output:** Stored on the same **Questionnaire** row (`ai_summary`, `ai_red_flags`, `ai_analyzed_at`).
- **Trigger:** When an analyst views the Vendor Risk Summary, they can click **“Generate AI summary from responses”** inside the **AI-Assisted View** block. No change to the vendor-facing questionnaire flow.

**Value:** Analysts get a quick, consistent read of the questionnaire without re-reading six long answers. Red flags surface gaps that the numeric score alone might not highlight.

### Option 2: Natural-Language Risk Narrative

- **Input:** All risk-relevant context for the vendor in one place:
  - **From Vendor:** name, category, criticality, data sensitivity, status, regulation impact, inherent risk, VirusTotal risk score, residual risk.
  - **From latest Questionnaire:** control maturity score (`q_score`) and, when present, a reference to the **AI summary / red flags** from Option 1 (the narrative does not duplicate the full summary text to avoid redundancy).
  - **From Alerts:** open alerts (e.g. VirusTotal malicious/suspicious).
- **Process:** A rule-based generator (see `ai_analysis.generate_risk_narrative`) that writes a short **risk narrative** in plain English (context, threat intel, questionnaire/control maturity, alerts, and recommended next steps).
- **Output:** Stored on **Vendor** (`ai_risk_narrative`, `ai_narrative_generated_at`) so the narrative is stable and the UI can show “Last generated: …”.
- **Trigger:** From the Vendor Risk Summary page, **“Generate / Regenerate AI risk narrative”** inside the same **AI-Assisted View** block as the questionnaire summary.

**Value:** One place to read the full risk story (business context + threat intel + what the vendor said + alerts + residual risk) in language suitable for management or auditors.

### The Connection

- **Questionnaire** (same 6 Q&As) → **Option 1** runs on those answers → **AI summary + red flags** stored on **Questionnaire**.
- **Option 2** uses **that stored AI summary and red flags** (plus vendor attributes, VT, alerts, residual risk) to generate the **risk narrative**.
- So: **Questionnaire → AI analysis (Option 1) → stored summary/red flags → risk narrative (Option 2)**. The narrative is not generic; it reflects “what the vendor said” (via the AI summary) and “what the numbers and alerts say.” Both options form one coherent story for the end user.

---

## 3. User Flow (Meaningful and Impactful)

1. **Vendor** completes the questionnaire as today (no change).
2. **Analyst** opens **Vendor Risk Summary** for that vendor.
3. **Section “Questionnaire & AI-Assisted Interpretation”**  
   - **Raw evidence:** Table of Q1–Q6 answers and calculated score (unchanged).  
   - **Single “AI-Assisted View” block** (one place for all AI output):
     - **If** `ai_summary` / `ai_red_flags` exist: display **“AI summary of questionnaire responses”** and **“AI-identified gaps and considerations.”**  
     - **If not:** button **“Generate AI summary from responses”** → backend runs Option 1 → saves to Questionnaire → refresh.  
     - **Overall AI risk narrative:** If present, the stored narrative is shown with “Last generated: &lt;date&gt;.” Button **“Generate / Regenerate AI risk narrative”** runs Option 2 (vendor + latest questionnaire + alerts) and saves to Vendor.
4. **Order of operations:**  
   - Option 2 can always run with or without an AI questionnaire summary. When `ai_summary` exists, the narrative references it so the story is coherent without duplicating the full summary text.  
   - Recommended: generate the questionnaire summary first, then the risk narrative, so the narrative clearly ties to “what the vendor said.”

This keeps the questionnaire central and presents one coherent **AI-Assisted View** on the Vendor Risk Summary, so analysts see a single, non-redundant interpretation (summary + gaps + narrative) in one place.

---

## 4. Data Model Summary

| Where        | New fields (conceptual)        | Purpose |
|-------------|---------------------------------|--------|
| **Questionnaire** | `ai_summary` (Text), `ai_red_flags` (Text), `ai_analyzed_at` (DateTime) | Store Option 1 output; input to Option 2. |
| **Vendor**       | `ai_risk_narrative` (Text), `ai_narrative_generated_at` (DateTime)     | Store Option 2 output for display and “last generated.” |

No new questionnaire questions; no change to scoring logic or to the vendor submission flow.

---

## 5. Implementation (Current State)

1. **Schema:** Columns added to `Questionnaire` (`ai_summary`, `ai_red_flags`, `ai_analyzed_at`) and `Vendor` (`ai_risk_narrative`, `ai_narrative_generated_at`). Use `upgrade_db_ai_fields.py` for existing SQLite databases.
2. **Rule-based analysis:** Module `ai_analysis.py` provides:
   - `analyze_questionnaire(q1…q6, score) → QuestionnaireSummary` (Option 1).
   - `generate_risk_narrative(vendor, latest_questionnaire, alerts) → str` (Option 2); when `ai_summary`/`ai_red_flags` exist, the narrative references them without repeating the full text.
3. **Routes:**  
   - `POST /vendor/<id>/generate-ai-summary` (Option 1, store on Questionnaire).  
   - `POST /vendor/<id>/generate-risk-narrative` (Option 2, store on Vendor).
4. **UI:** Vendor Risk Summary has a single section **“Questionnaire & AI-Assisted Interpretation”** with one **“AI-Assisted View”** block containing: AI summary (or generate button), AI-identified gaps, and the overall risk narrative (with generate/regenerate button and “Last generated”).
5. **Documentation:** Methodology, REPORT_DRAFT, README, QUICK_START_GUIDE, THREAT_MODEL, and INTEGRATED_AI_DESIGN are updated to describe the combined flow and presentation.

---

## 6. Summary

- **Questionnaire structure:** Unchanged (same 6 questions, same scoring, same submission).
- **Option 1:** AI summary + red flags from questionnaire answers, stored on Questionnaire (rule-based in prototype).
- **Option 2:** Plain-English risk narrative per vendor using vendor context + questionnaire (and Option 1 when present) + VT + alerts, stored on Vendor (rule-based in prototype).
- **Connection:** Option 1 output informs Option 2; the narrative references the questionnaire summary when available and does not duplicate it. Both are shown together in one **AI-Assisted View** on the Vendor Risk Summary for a single, coherent story for the end user.
