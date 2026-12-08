"""规则引擎：等长归一化 + 紧凑归一化 + 关键词/正则匹配 + 区间去重。"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .normalize import is_ordinal_first, normalize_compact, normalize_text

RISK_ORDER: dict[str, int] = {"high": 3, "medium": 2, "low": 1, "none": 0}
DEFAULT_SUGGESTION = "（建议删除或改为客观、可举证表述）"


class RulesError(ValueError):
    """规则库格式错误。"""


@dataclass(frozen=True)
class RuleGroup:
    type: str
    name: str
    scope: str
    legal_basis: str
    risk_level: str
    keywords: tuple[str, ...]
    patterns: tuple[str, ...]
    description: str


@dataclass(frozen=True)
class RuleSet:
    version: str
    update_date: str
    groups: tuple[RuleGroup, ...]
    replacements: dict[str, str]

    @property
    def keyword_count(self) -> int:
        return sum(len(group.keywords) for group in self.groups)

    @property
    def pattern_count(self) -> int:
        return sum(len(group.patterns) for group in self.groups)

    @property
    def industries(self) -> tuple[str, ...]:
        names = {"general"}
        for group in self.groups:
            if group.scope.startswith("industry:"):
                names.add(group.scope.split(":", 1)[1])
        return tuple(sorted(names))

    @property
    def platforms(self) -> tuple[str, ...]:
        names: set[str] = set()
        for group in self.groups:
            if group.scope.startswith("platform:"):
                names.add(group.scope.split(":", 1)[1])
        return tuple(sorted(names))

    def metadata(self) -> dict[str, Any]:
        return {
            "rule_version": self.version,
            "update_date": self.update_date,
            "groups": len(self.groups),
            "keywords": self.keyword_count,
            "patterns": self.pattern_count,
            "industries": list(self.industries),
            "platforms": list(self.platforms),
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
            "scope": self.group.scope,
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

    required = {
        "type", "name", "scope", "legal_basis", "risk_level",
        "keywords", "patterns", "description",
    }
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
        scope = str(item["scope"])
        if scope != "all" and not (
            scope.startswith("industry:") or scope.startswith("platform:")
        ):
            raise RulesError(f"invalid scope: {scope}")
        keywords = tuple(dict.fromkeys(k for k in item["keywords"] if k))
        patterns = tuple(dict.fromkeys(p for p in item["patterns"] if p))
        if not keywords and not patterns:
            raise RulesError(f"rule group has no keywords or patterns: {item['type']}")
        for pattern in patterns:
            try:
                re.compile(pattern, flags=re.IGNORECASE)
            except re.error as exc:
                raise RulesError(f"invalid pattern in {item['type']}: {pattern}") from exc
        seen_types.add(item["type"])
        groups.append(
            RuleGroup(
                type=item["type"],
                name=item["name"],
                scope=scope,
                legal_basis=item["legal_basis"],
                risk_level=item["risk_level"],
                keywords=keywords,
                patterns=patterns,
                description=item["description"],
            )
        )

    if not groups:
        raise RulesError("rule_groups is empty")

    replacements = {
        str(key): str(value) for key, value in raw.get("replacements", {}).items()
    }

    return RuleSet(
        version=str(raw.get("rule_version", "unknown")),
        update_date=str(raw.get("update_date", "")),
        groups=tuple(groups),
        replacements=replacements,
    )


class ComplianceEngine:
    """确定性规则检测：关键词 + 正则 + 归一化，无模型调用、零 Token 成本。"""

    def __init__(self, ruleset: RuleSet) -> None:
        self.ruleset = ruleset
        self._compiled: dict[str, tuple[tuple[str, re.Pattern[str]], ...]] = {}
        for group in ruleset.groups:
            self._compiled[group.type] = tuple(
                (pattern, re.compile(pattern, flags=re.IGNORECASE))
                for pattern in group.patterns
            )

    def validate_context(self, industry: str, platform: str) -> None:
        if industry not in self.ruleset.industries:
            raise ValueError(
                f"unsupported industry: {industry!r}, allowed: {', '.join(self.ruleset.industries)}"
            )
        if platform not in self.ruleset.platforms:
            raise ValueError(
                f"unsupported platform: {platform!r}, allowed: {', '.join(self.ruleset.platforms)}"
            )

    def active_groups(self, industry: str, platform: str) -> tuple[RuleGroup, ...]:
        wanted = {"all", f"industry:{industry}", f"platform:{platform}"}
        return tuple(group for group in self.ruleset.groups if group.scope in wanted)

    def scan(self, text: str, industry: str = "general", platform: str = "douyin") -> list[Hit]:
        self.validate_context(industry, platform)
        orig = text or ""
        norm = normalize_text(orig)
        compact, cidx = normalize_compact(orig)

        hits: list[Hit] = []
        seen: set[tuple[str, str, str, int]] = set()
        occupied: list[tuple[int, int]] = []

        def overlaps(start: int, end: int) -> bool:
            return any(start < used_end and used_start < end for used_start, used_end in occupied)

        def take_compact(group: RuleGroup, kind: str, token: str, cstart: int, cend: int) -> None:
            key = (group.type, kind, token, cstart)
            if key in seen:
                return
            start = cidx[cstart]
            end = cidx[min(cend - 1, len(cidx) - 1)] + 1
            if overlaps(start, end):
                return
            seen.add(key)
            occupied.append((start, end))
            hits.append(Hit(group, orig[start:end], start, end))

        for group in self.active_groups(industry, platform):
            for word in group.keywords:
                normalized_word = normalize_text(word)
                if not normalized_word:
                    continue
                start = norm.find(normalized_word)
                while start != -1:
                    if word == "第一" and is_ordinal_first(norm, start + len(normalized_word)):
                        start = norm.find(normalized_word, start + len(normalized_word))
                        continue
                    key = (group.type, "word", normalized_word, start)
                    if key not in seen:
                        seen.add(key)
                        end = start + len(normalized_word)
                        occupied.append((start, end))
                        hits.append(Hit(group, word, start, end))
                    start = norm.find(normalized_word, start + len(normalized_word))

            for _pattern, regex in self._compiled[group.type]:
                for match in regex.finditer(norm):
                    start, end = match.start(), match.end()
                    if end <= start:
                        continue
                    key = (group.type, "pattern", match.group(0), start)
                    if key in seen:
                        continue
                    seen.add(key)
                    occupied.append((start, end))
                    hits.append(Hit(group, orig[start:end], start, end))

            for word in group.keywords:
                compact_word = normalize_compact(word)[0]
                if not compact_word:
                    continue
                cstart = compact.find(compact_word)
                while cstart != -1:
                    cend = cstart + len(compact_word)
                    if not (word == "第一" and is_ordinal_first(compact, cend)):
                        take_compact(group, "compact_word", compact_word, cstart, cend)
                    cstart = compact.find(compact_word, cend)

            for _pattern, regex in self._compiled[group.type]:
                for match in regex.finditer(compact):
                    cstart, cend = match.start(), match.end()
                    if cend <= cstart:
                        continue
                    take_compact(group, "compact_pattern", match.group(0), cstart, cend)

        return _dedupe_hits(hits)

    def check(
        self,
        text: str,
        return_suggestion: bool = True,
        industry: str = "general",
        platform: str = "douyin",
    ) -> dict[str, Any]:
        hits = self.scan(text, industry=industry, platform=platform)
        risk_level = "none"
        for hit in hits:
            if RISK_ORDER[hit.group.risk_level] > RISK_ORDER[risk_level]:
                risk_level = hit.group.risk_level

        return {
            "risk_level": risk_level,
            "is_compliant": RISK_ORDER[risk_level] < RISK_ORDER["medium"],
            "hit_count": len(hits),
            "hit_rules": [hit.as_dict() for hit in hits],
            "suggestion": build_suggestion(hits, self.ruleset.replacements)
            if return_suggestion
            else "",
        }


def _dedupe_hits(hits: list[Hit]) -> list[Hit]:
    """同一处原文只保留最严重、最具体的一条，避免多条规则重复告警。"""
    ranked = sorted(
        hits,
        key=lambda hit: (
            -RISK_ORDER[hit.group.risk_level],
            -(hit.end - hit.start),
            hit.start,
        ),
    )
    kept: list[Hit] = []
    spans: list[tuple[int, int]] = []
    for hit in ranked:
        if any(hit.start < end and start < hit.end for start, end in spans):
            continue
        kept.append(hit)
        spans.append((hit.start, hit.end))
    kept.sort(key=lambda hit: (-RISK_ORDER[hit.group.risk_level], hit.start))
    return kept


def build_suggestion(hits: list[Hit], replacements: dict[str, str] | None = None) -> str:
    """按命中生成去重建议：优先用词级替换，其次每个规则只给一次整类建议。"""
    replacements = replacements or {}
    seen_keywords: set[str] = set()
    seen_groups: set[str] = set()
    items: list[str] = []
    for hit in hits:
        if hit.keyword in seen_keywords:
            continue
        seen_keywords.add(hit.keyword)
        replacement = (
            replacements.get(normalize_text(hit.keyword))
            or replacements.get(normalize_compact(hit.keyword)[0])
        )
        if replacement:
            items.append(f"「{hit.keyword}」→ {replacement}")
        elif hit.group.type not in seen_groups:
            items.append(f"{hit.group.name}：{hit.group.description.rstrip('。；; ')}")
        else:
            continue
        seen_groups.add(hit.group.type)
    return "；".join(f"{index}. {item}" for index, item in enumerate(items, start=1))
