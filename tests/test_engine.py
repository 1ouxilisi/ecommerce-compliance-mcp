from pathlib import Path

import pytest

from app.engine import ComplianceEngine, RulesError, load_rules

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "ecommerce_rules.json"


@pytest.fixture(scope="module")
def engine() -> ComplianceEngine:
    return ComplianceEngine(load_rules(RULES_PATH))


def test_rules_metadata(engine: ComplianceEngine) -> None:
    assert engine.ruleset.version == "v0.1.1"
    assert len(engine.ruleset.groups) == 5
    assert engine.ruleset.keyword_count >= 50


def test_sample_text_hits(engine: ComplianceEngine) -> None:
    data = engine.check("这款面霜七天根治皱纹，全网最低价，央视推荐")

    assert data["risk_level"] == "high"
    assert data["is_compliant"] is False
    assert data["hit_count"] == 3
    assert [(hit["keyword"], hit["position"]) for hit in data["hit_rules"]] == [
        ("根治", [6, 8]),
        ("全网最低价", [11, 16]),
        ("央视推荐", [17, 21]),
    ]


def test_clean_text(engine: ComplianceEngine) -> None:
    data = engine.check("这款杯子采用食品级不锈钢，容量 500 毫升，适合日常通勤使用")

    assert data["risk_level"] == "none"
    assert data["is_compliant"] is True
    assert data["hit_count"] == 0
    assert data["hit_rules"] == []
    assert data["suggestion"] == ""


def test_longest_match_wins(engine: ComplianceEngine) -> None:
    data = engine.check("全场全网最低价，错过再等一年")

    keywords = [hit["keyword"] for hit in data["hit_rules"]]
    assert "全网最低价" in keywords
    assert "全网最低" not in keywords


def test_no_superlative_false_positive(engine: ComplianceEngine) -> None:
    data = engine.check("最近天气不错，最多三个人，最后一步再确认")

    assert data["hit_count"] == 0


def test_medium_is_not_compliant(engine: ComplianceEngine) -> None:
    data = engine.check("最后一天，仅此一次")

    assert data["risk_level"] == "medium"
    assert data["is_compliant"] is False
    assert data["hit_count"] == 2


def test_suggestion_deduplicates(engine: ComplianceEngine) -> None:
    data = engine.check("根治，根治，根治")

    assert data["hit_count"] == 3
    assert data["suggestion"].count("根治") == 1


def test_suggestion_can_be_disabled(engine: ComplianceEngine) -> None:
    data = engine.check("全网最低价", return_suggestion=False)

    assert data["suggestion"] == ""


def test_position_counts_unicode_chars(engine: ComplianceEngine) -> None:
    data = engine.check("😀根治")

    assert data["hit_rules"][0]["position"] == [1, 3]


def test_invalid_rules_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"rule_version": "x", "rule_groups": []}', encoding="utf-8")

    with pytest.raises(RulesError):
        load_rules(bad)
