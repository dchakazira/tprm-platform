import pytest

from tests.conftest import BEST
from tprm import scoring

NONE = {"certification": "none", "encryption": "none", "breaches": "open",
        "access": "none", "incident": "none", "backup": "none"}


@pytest.mark.parametrize("criticality, sensitivity, expected", [
    ("Low", "Low", 20), ("Low", "Medium", 40), ("Medium", "Low", 40), ("Low", "High", 60), ("High", "Low", 60),
    ("Medium", "Medium", 60), ("Medium", "High", 80), ("High", "Medium", 80), ("High", "High", 100)])
def test_every_cell_of_the_inherent_risk_grid(criticality, sensitivity, expected):
    assert scoring.inherent_risk(criticality, sensitivity) == expected


def test_question_points_add_up_to_100():
    assert sum(q.points for q in scoring.QUESTIONS) == 100


def test_best_and_worst_questionnaires():
    assert scoring.control_maturity(BEST) == 100
    assert scoring.control_maturity(NONE) == 0


@pytest.mark.parametrize("question", scoring.QUESTIONS, ids=lambda q: q.key)
def test_not_sure_and_missing_answers_earn_nothing(question):
    lost = 100 - question.points
    assert scoring.control_maturity({**BEST, question.key: "unsure"}) == lost
    assert scoring.control_maturity({**BEST, question.key: "made-up"}) == lost
    assert scoring.control_maturity({k: v for k, v in BEST.items() if k != question.key}) == lost


def test_every_answer_below_full_points_has_a_follow_up():
    for question in scoring.QUESTIONS:
        for option in question.options:
            assert bool(option.gap) == (option.credit < 1), (question.key, option.key)


def test_gaps_list_the_largest_loss_first():
    found = scoring.gaps({**BEST, "certification": "partial", "encryption": "none"})
    assert [question.key for question, _ in found] == ["encryption", "certification"]
    assert scoring.gaps(BEST) == []


def test_good_controls_lower_risk():
    """The first version used max(), so controls could never lower the score."""
    assert scoring.residual_risk(100, 100, None) == 50
    assert scoring.residual_risk(100, 50, None) == 75
    assert scoring.residual_risk(100, 0, None) == 100


def test_no_answers_is_never_better_than_bad_answers():
    assert scoring.residual_risk(80, None, None) == scoring.residual_risk(80, 0, None) == 80


def test_more_maturity_never_raises_risk():
    for inherent in (20, 40, 60, 80, 100):
        scores = [scoring.residual_risk(inherent, m, None) for m in range(101)]
        assert scores == sorted(scores, reverse=True)
        assert min(scores) >= inherent / 2


def test_detections_set_a_minimum_and_clean_results_lower_nothing():
    assert scoring.residual_risk(20, 100, 90) == 90
    assert scoring.residual_risk(100, 100, 40) == 50
    assert scoring.residual_risk(80, None, 0) == scoring.residual_risk(80, None, None)


@pytest.mark.parametrize("malicious, suspicious, expected", [
    (0, 0, 0), (0, 1, 35), (1, 0, 40), (2, 0, 50), (3, 0, 60), (4, 1, 75), (6, 0, 90), (7, 0, 100), (60, 9, 100)])
def test_threat_score_grows_with_detections(malicious, suspicious, expected):
    assert scoring.threat_score(malicious, suspicious) == expected


@pytest.mark.parametrize("score, expected", [
    (0, "Low"), (20, "Low"), (21, "Medium"), (50, "Medium"), (51, "High"), (80, "High"), (81, "Critical"),
    (100, "Critical")])
def test_level_boundaries(score, expected):
    assert scoring.level(score) == expected
