"""检测服务层：REST 与 MCP 共用同一套输入校验、结果组装逻辑。"""

from __future__ import annotations

from typing import Any

from .engine import RISK_ORDER, ComplianceEngine, RuleSet


class CheckInputError(ValueError):
    """输入不合法，REST 侧映射为业务码 1001。"""


def validate_text(text: str, max_length: int) -> None:
    if not text.strip():
        raise CheckInputError("text is empty")
    if len(text) > max_length:
        raise CheckInputError(f"text exceeds {max_length} characters")


def build_batch_result(
    engine: ComplianceEngine,
    texts: list[str],
    max_length: int,
    max_batch: int,
    return_suggestion: bool = True,
    industry: str = "general",
    platform: str = "douyin",
) -> dict[str, Any]:
    if not texts:
        raise CheckInputError("texts is empty")
    if len(texts) > max_batch:
        raise CheckInputError(f"texts exceeds {max_batch} items")
    for index, text in enumerate(texts):
        if not text.strip():
            raise CheckInputError(f"texts[{index}] is empty")
        if len(text) > max_length:
            raise CheckInputError(f"texts[{index}] exceeds {max_length} characters")

    results = [
        {
            "index": index,
            **engine.check(
                text,
                return_suggestion=return_suggestion,
                industry=industry,
                platform=platform,
            ),
        }
        for index, text in enumerate(texts)
    ]

    risk_level = "none"
    for item in results:
        if RISK_ORDER[item["risk_level"]] > RISK_ORDER[risk_level]:
            risk_level = item["risk_level"]
    compliant_count = sum(1 for item in results if item["is_compliant"])

    return {
        "total": len(results),
        "compliant_count": compliant_count,
        "non_compliant_count": len(results) - compliant_count,
        "risk_level": risk_level,
        "total_hits": sum(item["hit_count"] for item in results),
        "results": results,
    }


def rules_summary(ruleset: RuleSet) -> dict[str, Any]:
    return {
        "rule_version": ruleset.version,
        "update_date": ruleset.update_date,
        "group_count": len(ruleset.groups),
        "keyword_count": ruleset.keyword_count,
        "pattern_count": ruleset.pattern_count,
        "industries": list(ruleset.industries),
        "platforms": list(ruleset.platforms),
        "groups": [
            {
                "type": group.type,
                "name": group.name,
                "scope": group.scope,
                "legal_basis": group.legal_basis,
                "risk_level": group.risk_level,
                "description": group.description,
                "keyword_count": len(group.keywords),
                "pattern_count": len(group.patterns),
            }
            for group in ruleset.groups
        ],
    }
