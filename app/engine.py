"""规则引擎：加载规则库、扫描文本、输出结构化检测结果。"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

RISK_ORDER: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "none": 0}

SUGGESTION_TEMPLATES: dict[str, str] = {
    "absolute_term": "删除「{kw}」或改为可举证的客观描述",
    "false_efficacy": "删除「{kw}」等功效承诺，普通商品不得宣称医疗效果",
    "price_fraud": "核对「{kw}」的价格依据，保留真实原价与活动期限凭证",
    "induce_violation": "移除「{kw}」等诱导表述，改为平台内合规引导",
    "false_certification": "删除「{kw}」，或补充对应授权、认证证明文件",
}
DEFAULT_SUGGESTION_TEMPLATE = "删除或改写「{kw}」"


class RulesError(ValueError):
    """规则库格式错误。"""


@dataclass(frozen=True)
class RuleGroup:
    type: str
    name: str
    legal_basis: str
    risk_level: str
    keywords: tuple[str, ...]
    description: str


@dataclass(frozen=True)
class RuleSet:
    version: str
    update_date: str
    groups: tuple[RuleGroup, ...]

    @property
    def keyword_count(self) -> int:
        return sum(len(group.keywords) for group in self.groups)

    def metadata(self) -> dict[str, Any]:
        return {
            "rule_version": self.version,
            "update_date": self.update_date,
            "groups": len(self.groups),
            "keywords": self.keyword_count,
        }


@dataclass(frozen=True)
class Hit:
    group: RuleGroup
    keyword: str
    start: int
    end: int

    def as_dict(self) -> dict[str, Any]:
        return {
            "type": self.group.type,
            "name": self.group.name,
            "risk_level": self.group.risk_level,
            "keyword": self.keyword,
            "position": [self.start, self.end],
            "description": self.group.description,
            "legal_basis": self.group.legal_basis,
        }


def load_rules(path: str | Path) -> RuleSet:
    """读取并校验规则库，格式错误直接抛 RulesError（启动期失败优于带病运行）。"""
    rule_path = Path(path)
    try:
        raw = json.loads(rule_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise RulesError(f"rule file not found: {rule_path}") from exc
    except json.JSONDecodeError as exc:
        raise RulesError(f"invalid json in {rule_path}: {exc}") from exc

    required = {"type", "name", "legal_basis", "risk_level", "keywords", "description"}
    groups: list[RuleGroup] = []
    seen_types: set[str] = set()

    for item in raw.get("rule_groups", []):
        missing = required - item.keys()
        if missing:
            raise RulesError(f"rule group missing fields: {sorted(missing)}")
        if item["type"] in seen_types:
            raise RulesError(f"duplicate rule type: {item['type']}")
        if item["risk_level"] not in {"high", "medium", "low"}:
            raise RulesError(f"invalid risk_level: {item['risk_level']}")
        keywords = tuple(dict.fromkeys(k for k in item["keywords"] if k))
        if not keywords:
            raise RulesError(f"rule group has no keywords: {item['type']}")
        seen_types.add(item["type"])
        groups.append(
            RuleGroup(
                type=item["type"],
                name=item["name"],
                legal_basis=item["legal_basis"],
                risk_level=item["risk_level"],
                keywords=keywords,
                description=item["description"],
            )
        )

    if not groups:
        raise RulesError("rule_groups is empty")

    return RuleSet(
        version=str(raw.get("rule_version", "unknown")),
        update_date=str(raw.get("update_date", "")),
        groups=tuple(groups),
    )


class ComplianceEngine:
    """基于关键词的确定性检测，无模型调用、零 Token 成本。"""

    def __init__(self, ruleset: RuleSet) -> None:
        self.ruleset = ruleset
        index: dict[str, list[tuple[str, RuleGroup]]] = {}
        for group in ruleset.groups:
            for keyword in group.keywords:
                index.setdefault(keyword[0], []).append((keyword, group))
        # 同一首字下按长度倒序，保证最长匹配优先（「全网最低价」不会被「全网最低」截断）
        for candidates in index.values():
            candidates.sort(key=lambda pair: len(pair[0]), reverse=True)
        self._index = index

    def scan(self, text: str) -> list[Hit]:
        hits: list[Hit] = []
        i, n = 0, len(text)
        while i < n:
            matched: tuple[str, RuleGroup] | None = None
            for keyword, group in self._index.get(text[i], ()):
                if text.startswith(keyword, i):
                    matched = (keyword, group)
                    break
            if matched is None:
                i += 1
                continue
            keyword, group = matched
            hits.append(Hit(group=group, keyword=keyword, start=i, end=i + len(keyword)))
            i += len(keyword)
        return hits

    def check(self, text: str, return_suggestion: bool = True) -> dict[str, Any]:
        hits = self.scan(text)
        risk_level = "none"
        for hit in hits:
            if RISK_ORDER[hit.group.risk_level] > RISK_ORDER[risk_level]:
                risk_level = hit.group.risk_level

        return {
            "risk_level": risk_level,
            "is_compliant": RISK_ORDER[risk_level] < RISK_ORDER["medium"],
            "hit_count": len(hits),
            "hit_rules": [hit.as_dict() for hit in hits],
            "suggestion": build_suggestion(hits) if return_suggestion else "",
        }


def build_suggestion(hits: list[Hit]) -> str:
    """按命中顺序生成去重后的改写建议。"""
    seen: set[str] = set()
    items: list[str] = []
    for hit in hits:
        if hit.keyword in seen:
            continue
        seen.add(hit.keyword)
        template = SUGGESTION_TEMPLATES.get(hit.group.type, DEFAULT_SUGGESTION_TEMPLATE)
        items.append(template.format(kw=hit.keyword))
    return "；".join(f"{idx}. {item}" for idx, item in enumerate(items, start=1))
