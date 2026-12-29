"""从 livestream-compliance-guard 规则源生成电商合规规则库。

用法：
    python scripts/build_rules.py \
        --core E:/projects/livestream-compliance-guard/rules/rules.v1.json \
        --plugins E:/projects/livestream-compliance-guard/rules/plugins/cosmetics.json \
                  E:/projects/livestream-compliance-guard/rules/plugins/food.json \
        --out rules/ecommerce_rules.json
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

TYPE_BY_CATEGORY: dict[str, str] = {
    "绝对化用语": "absolute_term",
    "泛化最高级": "generic_superlative",
    "虚假/误导宣传": "false_misleading",
    "升值/投资承诺": "investment_promise",
    "医疗/功效宣称": "medical_efficacy",
    "迷信/伪科学功效": "superstition",
    "站外导流/违规交易": "offsite_douyin",
    "违规交易/诱导": "offsite_taobao",
    "翡翠-升值/捡漏诱导": "jadeite_investment",
    "翡翠-夸饰品相": "jadeite_exaggeration",
    "翡翠-术语提示": "jadeite_terms",
    "诱导性话术": "inducement_low",
    "速效/时效断言": "rapid_efficacy",
    "资质与引证（需举证）": "qualification_claim",
    "诱导互动": "engagement_inducement",
    "价格表述（需举证）": "price_claim",
    "化妆品-医疗作用宣称": "cosmetics_medical",
    "化妆品-速效与安全性断言": "cosmetics_rapid_safety",
    "化妆品-贬低同类与无依据数据": "cosmetics_disparagement",
    "食品-疾病治疗宣称": "food_disease",
    "食品-功效安全性断言保证": "food_safety_claim",
    "食品-医疗代言与健康恐惧": "food_endorsement_fear",
}

# 同一类别在不同平台各有一条规则，按 scope 区分 type。
TYPE_BY_CATEGORY_SCOPE: dict[tuple[str, str], str] = {
    ("站外导流/违规交易", "platform:kuaishou"): "offsite_kuaishou",
    ("站外导流/违规交易", "platform:shipinhao"): "offsite_shipinhao",
}


def _slug(rule: dict[str, Any]) -> str:
    category = rule["category"]
    scope = rule.get("scope", "all")
    if (category, scope) in TYPE_BY_CATEGORY_SCOPE:
        return TYPE_BY_CATEGORY_SCOPE[(category, scope)]
    if category not in TYPE_BY_CATEGORY:
        raise KeyError(f"未映射的规则类别：{category}（scope={scope}）")
    return TYPE_BY_CATEGORY[category]


def _clean(values: list[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _convert(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        "type": _slug(rule),
        "name": rule["category"],
        "scope": rule.get("scope", "all"),
        "legal_basis": rule.get("law", ""),
        "risk_level": rule["severity"],
        "keywords": _clean(rule.get("words", [])),
        "patterns": _clean(rule.get("patterns", [])),
        "description": rule.get("tip", ""),
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--core", required=True)
    parser.add_argument("--plugins", nargs="*", default=[])
    parser.add_argument("--out", required=True)
    parser.add_argument("--version", default="v1.7")
    parser.add_argument("--date", default="2026-12-18")
    args = parser.parse_args()

    core = json.loads(Path(args.core).read_text(encoding="utf-8"))
    groups = [_convert(rule) for rule in core["rules"]]
    replacements: dict[str, str] = dict(core.get("replacements", {}))

    plugins: list[str] = []
    for plugin_path in args.plugins:
        plugin = json.loads(Path(plugin_path).read_text(encoding="utf-8"))
        groups.extend(_convert(rule) for rule in plugin["rules"])
        replacements.update(plugin.get("replacements", {}))
        plugins.append(Path(plugin_path).stem)

    types = [group["type"] for group in groups]
    if len(types) != len(set(types)):
        raise SystemExit(f"重复的 type：{types}")

    output = {
        "rule_version": args.version,
        "update_date": args.date,
        "source": "livestream-compliance-guard rules.v1.json"
        + (f" + plugins: {', '.join(plugins)}" if plugins else ""),
        "rule_groups": groups,
        "replacements": replacements,
    }
    Path(args.out).write_text(
        json.dumps(output, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )

    keyword_count = sum(len(group["keywords"]) for group in groups)
    pattern_count = sum(len(group["patterns"]) for group in groups)
    print(f"groups={len(groups)} keywords={keyword_count} patterns={pattern_count}")


if __name__ == "__main__":
    main()
