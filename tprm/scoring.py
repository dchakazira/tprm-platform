"""Risk scoring rules.

Nothing in this file touches the database, the web or the clock, so every
number shown in the app can be reproduced by hand. docs/RISK_METHOD.md explains
why each rule exists.

Two scales point in opposite directions:
  * risk scores (inherent, threat, residual): 0 is best, 100 is worst
  * control maturity:                         100 is best, 0 is worst
"""

from __future__ import annotations

from dataclasses import dataclass

RATINGS = ("Low", "Medium", "High")
LEVEL_LIMITS = (("Low", 20), ("Medium", 50), ("High", 80), ("Critical", 100))

# Vendors mark their own answers, and nobody has verified them. Even a perfect
# questionnaire can therefore remove at most half of the inherent risk.
MAX_CONTROL_CREDIT = 0.5


@dataclass(frozen=True)
class Option:
    key: str
    label: str
    credit: float  # share of the question's points: 1, 0.5 or 0
    gap: str = ""  # what an analyst should follow up, empty when there is none


@dataclass(frozen=True)
class Question:
    key: str
    title: str
    text: str
    points: int
    csf: str  # NIST CSF 2.0 subcategories this question relates to
    options: tuple[Option, ...]

    def option(self, key: str | None) -> Option | None:
        return next((o for o in self.options if o.key == key), None)


def _unsure(gap: str) -> Option:
    return Option("unsure", "Not sure", 0, gap)


QUESTIONS = (
    Question(
        "certification", "Independent assurance",
        "Has an independent auditor checked your security program?",
        15, "ID.RA-10",
        (
            Option("current", "Yes: a current ISO 27001 certificate or SOC 2 Type II report", 1),
            Option("partial", "Partly: in progress, or SOC 2 Type I only", 0.5,
                   "Independent assurance is incomplete. Ask for the target date and the interim report."),
            Option("none", "No", 0,
                   "No independent assurance. Ask for policies, recent test results or a customer audit right."),
            _unsure("The vendor does not know whether it has independent assurance. Ask for a named security contact."),
        ),
    ),
    Question(
        "encryption", "Encryption",
        "Is our data encrypted while stored and while being sent?",
        20, "PR.DS-01, PR.DS-02",
        (
            Option("both", "Yes: both stored and sent", 1),
            Option("one", "Only one of the two", 0.5,
                   "Encryption covers only stored or only sent data. Ask which one, and when the other will be fixed."),
            Option("none", "Neither", 0,
                   "Data is not encrypted. Do not share sensitive data until this is fixed."),
            _unsure("Encryption is unconfirmed. Ask for a written statement of methods used."),
        ),
    ),
    Question(
        "breaches", "Recent breaches",
        "Have you had a security breach in the last 24 months?",
        15, "GV.SC-07",
        (
            Option("none", "No known breach", 1),
            Option("closed", "Yes: resolved, and we can share what was fixed", 0.5,
                   "A breach was reported as resolved. Ask for the incident summary and proof of the fixes."),
            Option("open", "Yes: still being investigated or fixed", 0,
                   "A breach is still open. Ask whether our data is involved before sharing anything more."),
            _unsure("Breach history is unconfirmed. Ask how the vendor would detect one."),
        ),
    ),
    Question(
        "access", "Access control",
        "Do you use multi-factor sign-in and limit staff to the access they need?",
        20, "PR.AA-03, PR.AA-05",
        (
            Option("full", "Yes: multi-factor for all staff, and role-based access", 1),
            Option("partial", "Partly: for example, multi-factor for administrators only", 0.5,
                   "Access control is partial. Ask which accounts lack multi-factor sign-in."),
            Option("none", "Neither", 0,
                   "No multi-factor sign-in or role-based access. A stolen password may be enough to reach our data."),
            _unsure("Access control is unconfirmed. Ask for the access policy."),
        ),
    ),
    Question(
        "incident", "Incident response",
        "Do you have an incident response plan, and has it been tested?",
        15, "GV.SC-08, ID.IM-02",
        (
            Option("tested", "Yes: written, and tested in the last 12 months", 1),
            Option("untested", "Written, but not tested in the last 12 months", 0.5,
                   "The incident plan is untested. Ask for a date for the next exercise."),
            Option("none", "No plan", 0,
                   "No incident plan. Agree in the contract how quickly we must be told about a breach."),
            _unsure("Incident planning is unconfirmed. Ask who would contact us after a breach."),
        ),
    ),
    Question(
        "backup", "Backup and recovery",
        "Do you back up our data, and have you tested restoring it?",
        15, "PR.DS-11",
        (
            Option("tested", "Yes: a restore was tested in the last 12 months", 1),
            Option("untested", "Backed up, but no restore tested in the last 12 months", 0.5,
                   "Backups exist but a restore is untested. Ask for a restore test and its result."),
            Option("none", "No backups", 0,
                   "No backups. Keep our own copy of anything this vendor holds."),
            _unsure("Backups are unconfirmed. Ask how long recovery would take."),
        ),
    ),
)


def inherent_risk(criticality: str, data_sensitivity: str) -> int:
    """Risk before any controls: 20, 40, 60, 80 or 100."""
    total = (RATINGS.index(criticality) + 1) + (RATINGS.index(data_sensitivity) + 1)
    return (total - 1) * 20


def control_maturity(choices: dict[str, str]) -> int:
    """Score a completed questionnaire. A missing or unknown answer earns nothing."""
    earned = 0.0
    for question in QUESTIONS:
        option = question.option(choices.get(question.key))
        if option:
            earned += question.points * option.credit
    return _round(earned)


def gaps(choices: dict[str, str]) -> list[tuple[Question, str]]:
    """Follow-ups, with the questions worth most points first."""
    found = []
    for question in QUESTIONS:
        option = question.option(choices.get(question.key))
        text = option.gap if option else "No answer was given. Ask again."
        if text:
            lost = question.points * (1 - (option.credit if option else 0))
            found.append((lost, question, text))
    found.sort(key=lambda item: -item[0])
    return [(question, text) for _, question, text in found]


def threat_score(malicious: int, suspicious: int) -> int:
    """Turn security-engine detections for a domain into a 0-100 score.

    One engine alone is often a false positive, so a single detection scores 40
    (Medium). Three reach High and six reach Critical. A "suspicious" verdict
    counts as half of a "malicious" one.
    """
    weight = malicious + suspicious / 2
    return 0 if weight <= 0 else min(100, _round(30 + 10 * weight))


def residual_risk(inherent: int, maturity: int | None, threat: int | None) -> int:
    """Risk left after controls.

    * Controls reduce inherent risk by up to MAX_CONTROL_CREDIT.
    * With no valid questionnaire (maturity is None) nothing is taken off.
    * Threat detections set a minimum, so good answers cannot hide a flagged domain.
    """
    credit = MAX_CONTROL_CREDIT * (maturity or 0) / 100
    return max(_round(inherent * (1 - credit)), threat or 0)


def level(score: int) -> str:
    for name, limit in LEVEL_LIMITS:
        if score <= limit:
            return name
    return "Critical"


def _round(value: float) -> int:
    """Round halves up. Python's round() sends 42.5 to 42, which surprises people."""
    return int(value + 0.5)
