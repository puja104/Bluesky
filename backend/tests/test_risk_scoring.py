"""Unit tests of the risk formula (no database)."""

import pytest

from app.models.enums import Confidence, Criticality, Severity
from app.risk.explain import describe_vector
from app.risk.scoring import RiskInput, RiskLevel, level_for, score_finding


def risk(**overrides) -> RiskInput:
    values = {
        "cvss_score": 8.1,
        "severity": Severity.HIGH,
        "known_exploited": False,
        "asset_ip": "192.168.1.10",
        "asset_criticality": Criticality.MEDIUM,
        "port": 8443,
        "confidence": Confidence.HIGH,
    }
    values.update(overrides)
    return RiskInput(**values)


def test_no_adjustments_matches_nvd_severity() -> None:
    result = score_finding(risk())
    assert result.score == 81.0
    assert result.level == RiskLevel.HIGH
    assert [f.name for f in result.factors] == ["CVSS base score"]

    for cvss, level in [(9.8, "critical"), (7.0, "high"), (5.3, "medium"), (2.1, "low")]:
        assert score_finding(risk(cvss_score=cvss)).level == level


@pytest.mark.parametrize(
    ("overrides", "expected", "factor"),
    [
        ({"asset_criticality": Criticality.CRITICAL}, 101.25, "Asset criticality"),
        ({"asset_criticality": Criticality.LOW}, 68.85, "Asset criticality"),
        ({"asset_ip": "8.8.8.8"}, 97.2, "Internet-facing address"),
        ({"port": 22}, 89.1, "Remote-access service"),
        ({"confidence": Confidence.MEDIUM}, 68.85, "Evidence confidence"),
        ({"known_exploited": True}, 101.0, "Known to be exploited"),
    ],
)
def test_each_factor(overrides: dict, expected: float, factor: str) -> None:
    result = score_finding(risk(**overrides))
    assert result.score == min(round(expected, 1), 100.0)
    assert factor in [f.name for f in result.factors]


def test_private_and_reserved_addresses_are_not_internet_facing() -> None:
    for ip in ("10.0.0.5", "127.0.0.1", "203.0.113.10", "fd00::1"):
        assert score_finding(risk(asset_ip=ip)).score == 81.0, ip


def test_combined_factors_and_cap() -> None:
    result = score_finding(
        risk(
            cvss_score=9.8,
            known_exploited=True,
            asset_ip="8.8.8.8",
            asset_criticality=Criticality.CRITICAL,
            port=3389,
        )
    )
    assert result.score == 100.0
    assert result.level == RiskLevel.CRITICAL
    assert len(result.factors) == 5


def test_unscored_cve_treated_as_medium() -> None:
    result = score_finding(risk(cvss_score=None, severity=Severity.UNKNOWN))
    assert result.score == 50.0
    assert result.level == RiskLevel.MEDIUM
    assert result.factors[0].name == "Not yet scored"


def test_level_boundaries() -> None:
    assert level_for(90.0) == "critical"
    assert level_for(89.9) == "high"
    assert level_for(40.0) == "medium"
    assert level_for(39.9) == "low"


@pytest.mark.parametrize(
    ("vector", "expected"),
    [
        (
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "Can be attacked over the network (no login needed, no user action needed, "
            "specific conditions required). If exploited, high impact on confidentiality, "
            "integrity and availability.",
        ),
        (
            "AV:N/AC:M/Au:N/C:C/I:N/A:N",
            "Can be attacked over the network (no login needed). If exploited, high impact "
            "on confidentiality.",
        ),
        (
            "CVSS:4.0/AV:L/AC:L/AT:N/PR:H/UI:N/VC:N/VI:N/VA:H/SC:N/SI:N/SA:N",
            "Can be attacked only with local access to the system (needs an administrator "
            "account, no user action needed). If exploited, high impact on availability.",
        ),
        ("", None),
        (None, None),
    ],
)
def test_vector_descriptions(vector: str | None, expected: str | None) -> None:
    assert describe_vector(vector) == expected
