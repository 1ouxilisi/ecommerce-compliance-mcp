from pathlib import Path

import pytest

from app.engine import ComplianceEngine, RulesError, load_rules

RULES_PATH = Path(__file__).resolve().parents[1] / "rules" / "ecommerce_rules.json"


@pytest.fixture(scope="module")
def engine() -> ComplianceEngine:
    return ComplianceEngine(load_rules(RULES_PATH))


def test_rules_metadata(engine: ComplianceEngine) -> None:
    assert engine.ruleset.version == "v1.7"
    assert len(engine.ruleset.groups) == 24
    assert engine.ruleset.keyword_count == 385
    assert engine.ruleset.pattern_count == 34
    assert engine.ruleset.industries == ("cosmetics", "food", "general", "jadeite")
    assert set(engine.ruleset.platforms) == {"douyin", "kuaishou", "shipinhao", "taobao"}


def test_sample_text_hits(engine: ComplianceEngine) -> None:
    data = engine.check("这款面霜七天根治皱纹，全网最低价，央视推荐")

    assert data["risk_level"] == "high"
    assert data["is_compliant"] is False
    assert data["hit_count"] == 2
    assert [(hit["keyword"], hit["position"]) for hit in data["hit_rules"]] == [
        ("根治", [6, 8]),
        ("全网最", [11, 14]),
    ]


def test_clean_text(engine: ComplianceEngine) -> None:
    data = engine.check("这款杯子采用食品级不锈钢，容量 500 毫升，适合日常通勤使用")

    assert data["risk_level"] == "none"
    assert data["is_compliant"] is True
    assert data["hit_count"] == 0
    assert data["hit_rules"] == []
    assert data["suggestion"] == ""


def test_longest_match_wins(engine: ComplianceEngine) -> None:
    data = engine.check("全场全网最便宜，错过再等一年")

    keywords = [hit["keyword"] for hit in data["hit_rules"]]
    assert "全网最便宜" in keywords
    assert "全网最" not in keywords


def test_no_superlative_false_positive(engine: ComplianceEngine) -> None:
    data = engine.check("最近天气不错，最多三个人，最后一步再确认")

    assert data["hit_count"] == 0


def test_ordinal_first_not_flagged(engine: ComplianceEngine) -> None:
    data = engine.check("第一步先清洁，第二款颜色，第三款尺寸")

    assert data["risk_level"] == "none"
    assert data["hit_count"] == 0


def test_ranking_first_is_flagged(engine: ComplianceEngine) -> None:
    data = engine.check("销量第一")

    assert data["risk_level"] == "high"
    assert data["hit_rules"][0]["keyword"] == "销量第一"


def test_normalization_bypass(engine: ComplianceEngine) -> None:
    spaced = engine.check("最 好")
    dotted = engine.check("NO·1")

    assert spaced["risk_level"] == "high"
    assert dotted["risk_level"] == "high"


def test_medium_is_not_compliant(engine: ComplianceEngine) -> None:
    data = engine.check("原价999，现价99")

    assert data["risk_level"] == "medium"
    assert data["is_compliant"] is False
    assert data["hit_count"] == 1


def test_suggestion_deduplicates(engine: ComplianceEngine) -> None:
    data = engine.check("最好，最好")

    assert data["hit_count"] == 2
    assert data["suggestion"].count("最好") == 1


def test_suggestion_can_be_disabled(engine: ComplianceEngine) -> None:
    data = engine.check("全网最低价", return_suggestion=False)

    assert data["suggestion"] == ""


def test_position_counts_unicode_chars(engine: ComplianceEngine) -> None:
    data = engine.check("😀根治")

    assert data["hit_rules"][0]["position"] == [1, 3]


def test_industry_scope(engine: ComplianceEngine) -> None:
    text = "天然翡翠A货吊坠，配鉴定证书，支持复检"

    general = engine.check(text)
    jadeite = engine.check(text, industry="jadeite")

    assert general["risk_level"] == "none"
    assert jadeite["risk_level"] == "low"
    assert jadeite["hit_rules"][0]["type"] == "jadeite_terms"


def test_platform_scope(engine: ComplianceEngine) -> None:
    text = "支付宝直转，私下转账"

    douyin = engine.check(text)
    taobao = engine.check(text, platform="taobao")

    assert douyin["hit_rules"][0]["type"] == "offsite_douyin"
    assert taobao["risk_level"] == "high"
    assert any(hit["type"] == "offsite_taobao" for hit in taobao["hit_rules"])


def test_invalid_context_rejected(engine: ComplianceEngine) -> None:
    with pytest.raises(ValueError, match="unsupported industry"):
        engine.check("测试", industry="unknown")
    with pytest.raises(ValueError, match="unsupported platform"):
        engine.check("测试", platform="unknown")


def test_invalid_rules_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text('{"rule_version": "x", "rule_groups": []}', encoding="utf-8")

    with pytest.raises(RulesError):
        load_rules(bad)


def test_invalid_pattern_rejected(tmp_path: Path) -> None:
    bad = tmp_path / "bad_pattern.json"
    bad.write_text(
        """
        {
          "rule_version": "x",
          "rule_groups": [
            {
              "type": "x",
              "name": "x",
              "scope": "all",
              "legal_basis": "",
              "risk_level": "high",
              "keywords": [],
              "patterns": ["("],
              "description": ""
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    with pytest.raises(RulesError, match="invalid pattern"):
        load_rules(bad)
