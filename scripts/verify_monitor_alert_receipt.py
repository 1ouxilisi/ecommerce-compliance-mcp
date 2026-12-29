#!/usr/bin/env python3
"""FramePilot 透明日志监控告警接收回执离线验签 CLI（v0.5.47）。

用途：独立验证 `monitor_alert_receiver.py` 返回的 Ed25519 签名接收回执：
- 严格校验回执结构、回执摘要与签名、接收方 key_id；
- 可选绑定原始告警信封（alert_sha256 / envelope_sha256 / sender_key_id 等）；
- 可选检查回执是否存在于带哈希链的接收账本且字段一致；
- 可选校验接收账本 Ed25519 签名检查点，并核对检查点与账本完全一致（防截断/分叉）。

退出码：0 回执及所选校验全部有效；1 签名/摘要/绑定/期望值/账本/检查点校验失败；2 输入结构或公钥非法。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

try:
    import external_anchor as anchor
    import monitor_alert_receiver as receiver
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import monitor_alert_receiver as receiver


def _load_json(path: Path, label: str) -> Any:
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read {label}: {exc}") from exc
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in {label}: {exc.msg}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 FramePilot 透明日志监控告警接收回执"
    )
    parser.add_argument("--receipt", required=True, help="接收回执 JSON 路径")
    parser.add_argument(
        "--public-key", required=True, help="钉扎的接收方 Ed25519 公钥 PEM 路径"
    )
    parser.add_argument(
        "--envelope", default="", help="可选：用于绑定校验的原始告警信封 JSON 路径"
    )
    parser.add_argument(
        "--ledger",
        default="",
        help="可选：接收账本 JSONL 路径，校验回执是否在链上且字段一致",
    )
    parser.add_argument(
        "--checkpoint",
        default="",
        help="可选：接收账本签名检查点 JSON 路径；与 --ledger 同用时校验二者完全一致",
    )
    parser.add_argument(
        "--expect-alert-sha256",
        default="",
        help="可选：期望的告警规范 JSON SHA-256",
    )
    parser.add_argument(
        "--expect-disposition",
        default="",
        choices=["accepted", "duplicate"],
        help="可选：期望的接收处置结果",
    )
    parser.add_argument("--out", default="", help="可选：校验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt.strip()).expanduser()
    envelope_doc: Any = None
    checkpoint_doc: Any = None
    ledger_info: dict[str, Any] | None = None
    try:
        doc = _load_json(receipt_path, "monitor alert receipt")
        receiver.validate_alert_receipt(doc)
        public_key, public_key_id = anchor.load_log_public_key(args.public_key.strip())
        if args.envelope.strip():
            envelope_doc = _load_json(
                Path(args.envelope.strip()).expanduser(), "monitor alert envelope"
            )
            import transparency_log_monitor as monitor

            monitor.validate_monitor_alert_envelope(envelope_doc)
        if args.ledger.strip():
            ledger_path = Path(args.ledger.strip()).expanduser()
            if not ledger_path.exists():
                raise ValueError(
                    f"failed to read monitor alert receiver ledger: {ledger_path} not found"
                )
            ledger_info = receiver.inspect_alert_receiver_ledger(ledger_path)
        if args.checkpoint.strip():
            checkpoint_doc = _load_json(
                Path(args.checkpoint.strip()).expanduser(),
                "monitor alert receiver checkpoint",
            )
            receiver.validate_alert_receiver_checkpoint(checkpoint_doc)
    except (ValueError, OSError) as exc:
        print(f"invalid monitor alert receipt input: {exc}", file=sys.stderr)
        return 2

    try:
        report = receiver.verify_alert_receipt(
            doc,
            public_key,
            public_key_id,
            envelope=envelope_doc,
            expected_alert_sha256=args.expect_alert_sha256.strip() or None,
            expected_disposition=args.expect_disposition or None,
        )
    except ValueError as exc:
        print(f"invalid monitor alert receipt input: {exc}", file=sys.stderr)
        return 2

    report["receipt_file"] = str(receipt_path)
    report["receiver_public_key_id"] = public_key_id
    if ledger_info is not None:
        ledger_valid = bool(ledger_info["valid"])
        entry = ledger_info["receipt_records"].get(doc["receipt_sha256"])
        ledger_receipt_found = entry is not None
        ledger_entry_matches = bool(
            entry is not None
            and entry["disposition"] == doc["disposition"]
            and entry["alert_sha256"] == doc["alert_sha256"]
            and entry["envelope_sha256"] == doc["envelope_sha256"]
        )
        ledger_errors = list(ledger_info["errors"])
        if not ledger_receipt_found:
            ledger_errors.append("receipt_sha256 not found in receiver ledger")
        elif not ledger_entry_matches:
            ledger_errors.append("receipt fields do not match receiver ledger record")
        report["ledger_valid"] = ledger_valid
        report["ledger_records"] = ledger_info["records"]
        report["ledger_accepted"] = ledger_info["accepted"]
        report["ledger_duplicates"] = ledger_info["duplicates"]
        report["ledger_head_hash"] = ledger_info["head_hash"]
        report["ledger_receipt_found"] = ledger_receipt_found
        report["ledger_entry_matches"] = ledger_entry_matches
        report["ledger_ledger_seq"] = entry["ledger_seq"] if entry else None
        report["errors"] = report["errors"] + ledger_errors
        report["valid"] = bool(
            report["valid"] and ledger_valid and ledger_receipt_found and ledger_entry_matches
        )

    if checkpoint_doc is not None:
        checkpoint_report = receiver.verify_alert_receiver_checkpoint(
            checkpoint_doc, public_key, public_key_id
        )
        report["checkpoint_file"] = str(
            Path(args.checkpoint.strip()).expanduser()
        )
        report["checkpoint_valid"] = checkpoint_report["valid"]
        report["checkpoint_signature_valid"] = checkpoint_report["signature_valid"]
        report["checkpoint_key_id_matches"] = checkpoint_report["key_id_matches"]
        report["checkpoint_sha256_matches"] = checkpoint_report[
            "checkpoint_sha256_matches"
        ]
        report["checkpoint_sha256"] = checkpoint_report["checkpoint_sha256"]
        report["checkpoint_records"] = checkpoint_report["records"]
        report["checkpoint_last_seq"] = checkpoint_report["last_seq"]
        report["checkpoint_accepted"] = checkpoint_report["accepted"]
        report["checkpoint_duplicates"] = checkpoint_report["duplicates"]
        report["checkpoint_head_hash"] = checkpoint_report["head_hash"]
        report["checkpoint_updated_at"] = checkpoint_report["updated_at"]
        report["checkpoint_ledger_matches"] = None
        checkpoint_errors = list(checkpoint_report["errors"])
        checkpoint_ledger_matches: bool | None = None
        if ledger_info is not None:
            comparison = receiver.compare_checkpoint_to_ledger(
                checkpoint_report, ledger_info
            )
            checkpoint_ledger_matches = bool(comparison["exact"])
            report["checkpoint_ledger_matches"] = checkpoint_ledger_matches
            if not checkpoint_ledger_matches:
                detail = "; ".join(comparison["mismatches"][:5])
                checkpoint_errors.append(
                    "receiver checkpoint does not match receiver ledger"
                    + (": " + detail if detail else "")
                )
        report["errors"] = report["errors"] + checkpoint_errors
        report["valid"] = bool(
            report["valid"]
            and checkpoint_report["valid"]
            and checkpoint_ledger_matches is not False
        )

    if args.out.strip():
        out_path = Path(args.out.strip()).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(
            json.dumps(report, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["valid"] else 1


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())