#!/usr/bin/env python3
"""FramePilot 透明日志监控证明离线验签 CLI（v0.5.43）。

用途：独立验证 `transparency_log_monitor.py --attestation-out` 生成的 Ed25519
监控证明，不依赖审计日志或联合验证清单：
- 严格校验监控证明结构；
- 校验签名、签名者 key_id、可选原始监控报告摘要；
- 要求证明声明为“有效且多镜像一致”；
- 可选按外部固定值比对 log_id、日志 key_id、最高树大小与根哈希。

退出码：0 证明有效；1 签名/摘要/声明/期望值校验失败；2 输入结构或公钥非法。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")

try:
    import external_anchor as anchor
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import transparency_log_monitor as monitor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 FramePilot 透明日志多镜像监控证明"
    )
    parser.add_argument("--attestation", required=True, help="监控证明 JSON 路径")
    parser.add_argument(
        "--public-key",
        required=True,
        help="钉扎的监控证明 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--report",
        default="",
        help="可选：原始监控报告 JSON，校验其摘要等于监控证明 report_sha256",
    )
    parser.add_argument(
        "--expect-log-id",
        default="",
        help="可选：期望的透明日志 log_id",
    )
    parser.add_argument(
        "--expect-checkpoint-key-id",
        default="",
        help="可选：期望的透明日志签名 key_id",
    )
    parser.add_argument(
        "--expect-highest-tree-size",
        type=int,
        default=None,
        help="可选：期望的监控观测最高树大小",
    )
    parser.add_argument(
        "--expect-highest-root-hash",
        default="",
        help="可选：期望的监控观测最高根哈希（64 位小写 hex）",
    )
    parser.add_argument(
        "--expect-sequence",
        type=int,
        default=None,
        help="可选：期望的监控证明序号（须为 v2 链式证明）",
    )
    parser.add_argument(
        "--previous-attestation",
        default="",
        help="可选：上一份监控证明 JSON，校验链摘要与序号连续性",
    )
    parser.add_argument("--out", default="", help="可选：校验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    try:
        att_doc = monitor.load_monitor_attestation(args.attestation.strip())
        public_key, public_key_id = anchor.load_log_public_key(
            args.public_key.strip()
        )
        previous_doc = None
        if args.previous_attestation.strip():
            previous_doc = monitor.load_monitor_attestation(
                args.previous_attestation.strip()
            )
            if "attestation_sequence" not in previous_doc:
                raise ValueError(
                    "previous monitor attestation chain fields unavailable (version 1)"
                )
    except (ValueError, OSError) as exc:
        print(f"invalid monitor attestation input: {exc}", file=sys.stderr)
        return 2

    report_doc = None
    report_path = args.report.strip()
    if report_path:
        try:
            raw = Path(report_path).expanduser().read_text(encoding="utf-8")
        except OSError as exc:
            print(f"invalid monitor report: {exc}", file=sys.stderr)
            return 2
        try:
            report_doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            print(f"invalid monitor report: {exc.msg}", file=sys.stderr)
            return 2
        if not isinstance(report_doc, dict):
            print("invalid monitor report: must be a JSON object", file=sys.stderr)
            return 2

    expected_tree_size = args.expect_highest_tree_size
    expected_root = args.expect_highest_root_hash.strip()
    if expected_root and not HEX64_RE.fullmatch(expected_root):
        print(
            "invalid monitor attestation input: --expect-highest-root-hash must be 64 lowercase hex characters",
            file=sys.stderr,
        )
        return 2
    expected_log_id = args.expect_log_id.strip()
    if expected_log_id and not anchor.LOG_ID_RE.fullmatch(expected_log_id):
        print(
            "invalid monitor attestation input: --expect-log-id malformed",
            file=sys.stderr,
        )
        return 2
    expected_key_id = args.expect_checkpoint_key_id.strip()
    if expected_key_id and not anchor.KEY_ID_RE.fullmatch(expected_key_id):
        print(
            "invalid monitor attestation input: --expect-checkpoint-key-id malformed",
            file=sys.stderr,
        )
        return 2
    if expected_tree_size is not None and expected_tree_size < 0:
        print(
            "invalid monitor attestation input: --expect-highest-tree-size must be non-negative",
            file=sys.stderr,
        )
        return 2
    if args.expect_sequence is not None and args.expect_sequence < 1:
        print(
            "invalid monitor attestation input: --expect-sequence must be a positive integer",
            file=sys.stderr,
        )
        return 2

    try:
        check = monitor.verify_monitor_attestation(
            att_doc,
            public_key,
            public_key_id,
            expected_log_id=expected_log_id or None,
            expected_checkpoint_key_id=expected_key_id or None,
            report_doc=report_doc,
            expected_sequence=args.expect_sequence,
            previous_attestation_doc=previous_doc,
        )
    except ValueError as exc:
        print(f"invalid monitor attestation input: {exc}", file=sys.stderr)
        return 2
    errors = list(check["errors"])
    if expected_tree_size is not None and att_doc["highest_tree_size"] != expected_tree_size:
        errors.append(
            f"highest_tree_size mismatch: expected {expected_tree_size}, got {att_doc['highest_tree_size']}"
        )
    if expected_root and att_doc["highest_root_hash"] != expected_root:
        errors.append(
            "highest_root_hash mismatch: expected "
            f"{expected_root}, got {att_doc['highest_root_hash']}"
        )
    valid = bool(check["valid"] and not errors)
    result: dict[str, Any] = {
        "valid": valid,
        "attestation_file": str(Path(args.attestation.strip()).expanduser()),
        "signature_valid": check["signature_valid"],
        "key_id_matches": check["key_id_matches"],
        "report_sha_matches": check["report_sha_matches"],
        "claims_valid": check["claims_valid"],
        "attestation_sequence": check["attestation_sequence"],
        "previous_attestation_sha256": check["previous_attestation_sha256"],
        "previous_attestation_sha_matches": check["previous_attestation_sha_matches"],
        "previous_sequence_ok": check["previous_sequence_ok"],
        "previous_signature_valid": check["previous_signature_valid"],
        "chain_valid": check["chain_valid"],
        "log_id": att_doc["log_id"],
        "checkpoint_key_id": att_doc["checkpoint_key_id"],
        "attestation_key_id": att_doc["attestation_key_id"],
        "highest_tree_size": att_doc["highest_tree_size"],
        "highest_root_hash": att_doc["highest_root_hash"],
        "report_valid": att_doc["report_valid"],
        "all_mirrors_consistent": att_doc["all_mirrors_consistent"],
        "errors": errors,
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        try:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 2
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())