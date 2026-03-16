"""Lightweight AI-style analysis helpers for questionnaires and vendor risk.

These functions deliberately use simple rule-based logic so that the prototype
remains self-contained and does not depend on external LLM APIs. In the report,
this can be framed as an interpretable AI assistant that explains and
summarises the existing risk model rather than replacing it.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Optional, Sequence


@dataclass
class QuestionnaireSummary:
    """Structured representation of AI-style questionnaire analysis."""

    summary: str
    red_flags: str
    generated_at: datetime


def _normalise(text: Optional[str]) -> str:
    return (text or "").strip()


def analyze_questionnaire(
    q1_certifications: Optional[str],
    q2_encryption: Optional[str],
    q3_breaches: Optional[str],
    q4_access_control: Optional[str],
    q5_incident_response: Optional[str],
    q6_business_continuity: Optional[str],
    score: Optional[int],
) -> QuestionnaireSummary:
    """Create a concise natural-language summary and red-flag list.

    The intent is to turn the six free-text answers plus the numeric score into
    a short narrative that an analyst can scan quickly.
    """

    q1 = _normalise(q1_certifications).lower()
    q2 = _normalise(q2_encryption).lower()
    q3 = _normalise(q3_breaches).lower()
    q4 = _normalise(q4_access_control).lower()
    q5 = _normalise(q5_incident_response).lower()
    q6 = _normalise(q6_business_continuity).lower()

    score_safe = score if isinstance(score, int) else 0

    # Build a short summary in plain language.
    fragments: list[str] = []

    if any(k in q1 for k in ("iso", "soc 2", "soc2", "certified", "certification")):
        fragments.append(
            "The vendor reports formal security certifications (for example ISO 27001 or SOC 2)."
        )
    elif "no" in q1:
        fragments.append("The vendor does not currently hold formal security certifications.")
    elif q1:
        fragments.append("The vendor provided some information on governance and certifications.")

    if "encrypt" in q2 or "encryption" in q2 or "aes" in q2 or "tls" in q2:
        fragments.append(
            "They describe using encryption for sensitive data, including details of technologies or configurations."
        )
    elif "yes" in q2:
        fragments.append(
            "They state that sensitive data is encrypted, but without much technical detail."
        )
    elif "no" in q2:
        fragments.append("They indicate that sensitive data is not consistently encrypted.")

    if "yes" in q3:
        fragments.append(
            "The vendor reports at least one security incident or breach within the last two years."
        )
    elif "no" in q3:
        fragments.append("They state that no significant security breaches occurred in the last two years.")

    if any(k in q4 for k in ("rbac", "role-based", "least privilege", "least-privilege", "mfa")):
        fragments.append(
            "Access control is based on role-based access and least privilege, with stronger mechanisms such as MFA."
        )
    elif "yes" in q4:
        fragments.append(
            "They confirm that access control and least-privilege principles are applied, but without detailed implementation evidence."
        )
    elif "no" in q4:
        fragments.append("They do not describe robust access control or least-privilege enforcement.")

    if any(k in q5 for k in ("tested", "tabletop", "exercise", "drill")):
        fragments.append(
            "An incident response plan exists and is tested through exercises or drills."
        )
    elif "yes" in q5:
        fragments.append(
            "They report having an incident response plan, although testing cadence is not clearly described."
        )
    elif "no" in q5:
        fragments.append("They indicate limited or no formal incident response planning.")

    if any(k in q6 for k in ("tested", "restore", "dr", "bc", "failover")):
        fragments.append(
            "Backups and business continuity or disaster recovery capabilities are in place and reportedly tested."
        )
    elif "yes" in q6:
        fragments.append(
            "They state that backups and continuity plans exist, but without explicit mention of testing."
        )
    elif "no" in q6:
        fragments.append("They do not describe reliable backups or business continuity planning.")

    if not fragments:
        fragments.append(
            "The vendor provided brief answers; overall control maturity is best interpreted via the numeric score."
        )

    summary_sentences = " ".join(fragments)
    summary = (
        f"Overall questionnaire control maturity score is approximately {score_safe} out of 100. "
        f"{summary_sentences}"
    )

    # Build simple red-flag list focused on control gaps.
    red_flags: list[str] = []

    if "no" in q1 or not q1:
        red_flags.append(
            "Limited evidence of formal security certifications or documented governance."
        )
    if "no" in q2 or ("yes" in q2 and "encrypt" not in q2 and "encryption" not in q2):
        red_flags.append("Encryption practices are weakly described or appear incomplete.")
    if "yes" in q3:
        red_flags.append(
            "Recent security incidents are reported; further details and corrective actions should be reviewed."
        )
    if "no" in q4 or "least privilege" not in q4:
        red_flags.append(
            "Least-privilege and role-based access controls are not clearly evidenced."
        )
    if "no" in q5 or "tested" not in q5:
        red_flags.append(
            "Incident response planning and regular exercising are not clearly demonstrated."
        )
    if "no" in q6 or "tested" not in q6:
        red_flags.append(
            "Backup and business continuity testing is not clearly evidenced, which may impact recoverability."
        )
    if score_safe < 50:
        red_flags.append(
            "The overall questionnaire score is low, suggesting material gaps in the control environment."
        )

    if not red_flags:
        red_flags.append(
            "No clear red flags identified from the questionnaire responses, but evidence should still be validated where critical."
        )

    red_flags_text = " ".join(f"- {item}" for item in red_flags)

    return QuestionnaireSummary(
        summary=summary,
        red_flags=red_flags_text,
        generated_at=datetime.utcnow(),
    )


def _join_non_empty(parts: Sequence[str]) -> str:
    return " ".join(p for p in parts if p)


def generate_risk_narrative(
    *,
    vendor,
    latest_questionnaire,
    alerts,
) -> str:
    """Generate a short plain-language risk narrative for a vendor.

    This function expects a SQLAlchemy ``Vendor`` instance, the latest
    ``Questionnaire`` (or ``None``), and a sequence of ``Alert`` instances.
    """

    paragraphs: list[str] = []

    # Context and inherent risk
    ctx_parts: list[str] = []
    ctx_parts.append(
        f"{vendor.name} is recorded as a {vendor.criticality or 'Medium'}-criticality vendor "
        f"handling {vendor.data_sensitivity or 'Medium'}-sensitivity data."
    )
    if vendor.regulation_impact:
        ctx_parts.append(f"It is associated with regulatory obligations such as {vendor.regulation_impact}.")
    ctx_parts.append(
        f"The calculated inherent risk score is {vendor.inherent_risk or 0} out of 100."
    )
    paragraphs.append(_join_non_empty(ctx_parts))

    # Threat intelligence and residual risk
    vt_score = vendor.risk_score or 0
    residual = vendor.overall_risk() or 0

    vt_phrase: str
    if vt_score == 0:
        vt_phrase = "VirusTotal checks currently show no malicious or suspicious detections for the vendor domain."
    elif vt_score <= 40:
        vt_phrase = (
            "VirusTotal reports a small number of suspicious indicators; these should be tracked but are not yet critical."
        )
    else:
        vt_phrase = (
            "VirusTotal indicates a materially elevated level of malicious or suspicious activity for the vendor domain."
        )

    risk_parts = [
        f"Threat intelligence risk (VirusTotal-derived score) is {vt_score}.",
        vt_phrase,
        f"The platform's composite residual risk for this vendor is {residual} out of 100.",
    ]
    paragraphs.append(" ".join(risk_parts))

    # Questionnaire and AI summary, if available
    if latest_questionnaire is not None:
        q_score = latest_questionnaire.q_score or 0
        q_text_parts: list[str] = [
            f"The most recent security questionnaire was completed on {latest_questionnaire.response_date} "
            f"with a control maturity score of {q_score} out of 100."
        ]

        if not getattr(latest_questionnaire, "ai_summary", None):
            q_text_parts.append(
                "The raw questionnaire responses should be reviewed for detailed control evidence."
            )

        if getattr(latest_questionnaire, "ai_red_flags", None):
            q_text_parts.append(
                f"Key gaps and considerations flagged by the AI assistant are highlighted in the AI summary section."
            )

        paragraphs.append(" ".join(q_text_parts))
    else:
        paragraphs.append(
            "No completed security questionnaire is available yet, so control maturity must be inferred from other evidence."
        )

    # Alerts
    open_alerts = [a for a in alerts if not a.is_read]
    if open_alerts:
        details = "; ".join(a.message for a in open_alerts[:3])
        extra = "" if len(open_alerts) <= 3 else f" (and {len(open_alerts) - 3} additional alerts)"
        paragraphs.append(
            f"There are currently {len(open_alerts)} open security alerts for this vendor, "
            f"including: {details}{extra}."
        )
    else:
        paragraphs.append("There are currently no open security alerts for this vendor in the platform.")

    # Advice / next steps based on residual risk
    if residual >= 81:
        advice = (
            "Given the critical residual risk, the vendor should be treated as high priority for "
            "remediation actions, contractual review, and potentially contingency planning."
        )
    elif residual >= 51:
        advice = (
            "Given the high residual risk, the vendor should remain under close monitoring with a "
            "clear remediation or assurance plan agreed and tracked."
        )
    elif residual >= 21:
        advice = (
            "Residual risk is moderate; standard monitoring and periodic reassessment are appropriate, "
            "with targeted follow-up on any outstanding gaps."
        )
    else:
        advice = (
            "Residual risk is currently low; routine monitoring and scheduled reviews are likely sufficient."
        )

    paragraphs.append(advice)

    return "\n\n".join(paragraphs)

