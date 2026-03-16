import math

import pytest

from app import Vendor, calculate_questionnaire_score


def test_calculate_questionnaire_score_positive_controls():
    score = calculate_questionnaire_score(
        "ISO 27001 and SOC2 certified",
        "Yes, AES-256 at rest and TLS 1.2+ in transit",
        "No breaches in the last 2 years",
        "Yes, RBAC and least privilege",
        "Yes, documented and tested IR plan",
        "Yes, tested backups and DR plan",
    )
    assert 80 <= score <= 100


def test_calculate_questionnaire_score_negative_controls():
    score = calculate_questionnaire_score(
        "No certifications",
        "No encryption",
        "Yes, multiple breaches",
        "No access control",
        "No incident response plan",
        "No backups or continuity planning",
    )
    assert 0 <= score <= 40


def test_overall_risk_prefers_residual_risk():
    v = Vendor(
        name="Test Vendor",
        domain="example.com",
        email="test@example.com",
    )
    v.residual_risk = 85
    assert v.overall_risk() == 85

