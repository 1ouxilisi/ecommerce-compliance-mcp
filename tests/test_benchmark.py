"""规则层基准回归：95 条用例必须全部通过、零误报。"""

from __future__ import annotations

from pathlib import Path

from app.engine import ComplianceEngine, load_rules
from scripts.evaluate import evaluate, load_cases, summarize

ROOT = Path(__file__).resolve().parents[1]


def _cases() -> list[dict]:
    cases: list[dict] = []
    for name, kind in (("benign.jsonl", "benign"), ("adversarial.jsonl", "adversarial")):
        for case in load_cases(ROOT / "evals" / "cases" / name):
            case["kind"] = kind
            cases.append(case)
    return cases


def test_rule_layer_benchmark() -> None:
    engine = ComplianceEngine(load_rules(ROOT / "rules" / "ecommerce_rules.json"))
    summary = summarize(evaluate(engine, _cases()))

    assert summary["total"] == 95
    assert summary["passed"] == 95
    assert summary["high_detected"] == summary["high_total"] == 51
    assert summary["clean_false_positive"] == 0
    assert summary["expect_any_hit"] == summary["expect_any_total"] == 32
