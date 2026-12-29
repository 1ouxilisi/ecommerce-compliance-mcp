"""规则层评测：跑 benign + adversarial 用例，输出通过率、检出率与误报率。"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.engine import RISK_ORDER, ComplianceEngine, load_rules  # noqa: E402

RISK_ALIAS = {"clean": "none", "none": "none", "low": "low", "medium": "medium", "high": "high"}


def load_cases(path: Path) -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            cases.append(json.loads(line))
    return cases


def normalize_risk(value: str) -> str:
    return RISK_ALIAS.get(value, value)


def evaluate(engine: ComplianceEngine, cases: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for case in cases:
        result = engine.check(
            case["text"],
            return_suggestion=False,
            industry=case.get("industry", "general"),
            platform=case.get("platform", "douyin"),
        )
        expected = normalize_risk(case["expect_risk"])
        actual = normalize_risk(result["risk_level"])
        if case["kind"] == "benign":
            passed = RISK_ORDER[actual] <= RISK_ORDER[expected]
        else:
            passed = RISK_ORDER[actual] >= RISK_ORDER[expected]

        expected_any = case.get("expect_any") or []
        keywords = [hit["keyword"] for hit in result["hit_rules"]]
        any_hit = None
        if expected_any:
            any_hit = any(
                token in keyword or keyword in token
                for token in expected_any
                for keyword in keywords
            )

        rows.append(
            {
                "id": case["id"],
                "kind": case["kind"],
                "expected": expected,
                "actual": actual,
                "passed": passed,
                "hits": result["hit_count"],
                "keywords": keywords,
                "expect_any_hit": any_hit,
                "note": case.get("note", ""),
            }
        )
    return rows


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    benign = [row for row in rows if row["kind"] == "benign"]
    adversarial = [row for row in rows if row["kind"] == "adversarial"]
    high_cases = [row for row in adversarial if row["expected"] == "high"]
    clean_cases = [row for row in benign if row["expected"] == "none"]
    any_checked = [row for row in rows if row["expect_any_hit"] is not None]

    return {
        "total": len(rows),
        "benign_total": len(benign),
        "adversarial_total": len(adversarial),
        "passed": sum(1 for row in rows if row["passed"]),
        "pass_rate": sum(1 for row in rows if row["passed"]) / len(rows) if rows else 0.0,
        "high_total": len(high_cases),
        "high_detected": sum(1 for row in high_cases if row["actual"] == "high"),
        "clean_total": len(clean_cases),
        "clean_false_positive": sum(1 for row in clean_cases if row["actual"] != "none"),
        "expect_any_total": len(any_checked),
        "expect_any_hit": sum(1 for row in any_checked if row["expect_any_hit"]),
        "levels": dict(Counter(row["actual"] for row in rows)),
    }


def render_markdown(rows: list[dict[str, Any]], summary: dict[str, Any]) -> str:
    failures = [row for row in rows if not row["passed"]]
    lines = [
        "# BENCHMARK · 规则层",
        "",
        f"- 用例：{summary['total']} 条（良性 {summary['benign_total']}，对抗 {summary['adversarial_total']}）",
        f"- 整体通过率：{summary['pass_rate'] * 100:.1f}%（{summary['passed']}/{summary['total']}）",
        f"- 高危样本检出率：{summary['high_detected'] / summary['high_total'] * 100:.1f}%（{summary['high_detected']}/{summary['high_total']}）"
        if summary["high_total"]
        else "- 高危样本检出率：无样本",
        f"- 干净样本误报率：{summary['clean_false_positive'] / summary['clean_total'] * 100:.1f}%（{summary['clean_false_positive']}/{summary['clean_total']}）"
        if summary["clean_total"]
        else "- 干净样本误报率：无样本",
        f"- expect_any 覆盖：{summary['expect_any_hit']}/{summary['expect_any_total']}",
        "",
        "## 未通过用例",
        "",
    ]
    if not failures:
        lines.append("无。")
    else:
        lines.append("| ID | 类型 | 期望 | 实际 | 命中 | 备注 |")
        lines.append("|---|---|---|---|---|---|")
        for row in failures:
            lines.append(
                f"| {row['id']} | {row['kind']} | {row['expected']} | {row['actual']} | "
                f"{row['hits']} | {row['note']} |"
            )
    return "\n".join(lines) + "\n"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rules", default="rules/ecommerce_rules.json")
    parser.add_argument("--cases", default="evals/cases")
    parser.add_argument("--out", default="")
    args = parser.parse_args()

    engine = ComplianceEngine(load_rules(args.rules))
    cases_dir = Path(args.cases)
    cases: list[dict[str, Any]] = []
    for name, kind in (("benign.jsonl", "benign"), ("adversarial.jsonl", "adversarial")):
        for case in load_cases(cases_dir / name):
            case["kind"] = kind
            cases.append(case)

    rows = evaluate(engine, cases)
    summary = summarize(rows)

    print(f"total={summary['total']} passed={summary['passed']} pass_rate={summary['pass_rate']:.3f}")
    print(f"high={summary['high_detected']}/{summary['high_total']} clean_fp={summary['clean_false_positive']}/{summary['clean_total']}")
    print(f"expect_any={summary['expect_any_hit']}/{summary['expect_any_total']}")
    for row in rows:
        if not row["passed"]:
            print(f"FAIL {row['id']} expected={row['expected']} actual={row['actual']} hits={row['hits']}")

    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_markdown(rows, summary), encoding="utf-8", newline="\n")
        print(f"report written: {args.out}")


if __name__ == "__main__":
    main()
