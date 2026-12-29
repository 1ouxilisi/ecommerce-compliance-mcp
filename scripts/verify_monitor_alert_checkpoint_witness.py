#!/usr/bin/env python3
"""FramePilot 检查点见证回执离线验签 CLI（v0.5.62）。

用途：独立验证独立见证服务签发的接收检查点见证回执：
- 严格校验见证回执结构、receipt_sha256、Ed25519 签名、witness_key_id 与 witness_id；
- 可选用钉扎的接收方公钥核对 receiver_key_id 并验证接收方检查点签名；
- 可选核对接收方检查点与见证回执锚定的记录数、计数、链头哈希与摘要完全一致。

退出码：0 回执及所选校验全部有效；1 签名/摘要/绑定/期望值/检查点校验失败；2 输入结构或公钥非法。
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
        description="离线校验 FramePilot 告警接收检查点见证回执"
    )
    parser.add_argument("--receipt", required=True, help="见证回执 JSON 路径")
    parser.add_argument(
        "--public-key", required=True, help="钉扎的见证方 Ed25519 公钥 PEM 路径"
    )
    parser.add_argument("--witness-id", required=True, help="期望的见证服务 witness_id")
    parser.add_argument(
        "--receiver-public-key",
        default="",
        help="可选：钉扎的接收方检查点 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--checkpoint",
        default="",
        help="可选：接收方检查点 JSON 路径，需同时提供 --receiver-public-key",
    )
    parser.add_argument("--out", default="", help="可选：校验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    receipt_path = Path(args.receipt.strip()).expanduser()
    checkpoint_doc: Any = None
    receiver_public_key: Any = None
    receiver_public_key_id: str | None = None
    try:
        doc = _load_json(receipt_path, "checkpoint witness receipt")
        receiver.validate_checkpoint_witness_receipt(doc)
        witness_public_key, witness_public_key_id = anchor.load_log_public_key(
            args.public_key.strip()
        )
        if args.receiver_public_key.strip():
            receiver_public_key, receiver_public_key_id = anchor.load_log_public_key(
                args.receiver_public_key.strip()
            )
        elif args.checkpoint.strip():
            raise ValueError("--checkpoint requires --receiver-public-key")
        if args.checkpoint.strip():
            checkpoint_doc = _load_json(
                Path(args.checkpoint.strip()).expanduser(),
                "monitor alert receiver checkpoint",
            )
            receiver.validate_alert_receiver_checkpoint(checkpoint_doc)
    except (ValueError, OSError) as exc:
        print(f"invalid checkpoint witness receipt input: {exc}", file=sys.stderr)
        return 2

    try:
        report = receiver.verify_checkpoint_witness_receipt(
            doc,
            witness_public_key,
            witness_public_key_id,
            expected_witness_id=args.witness_id.strip(),
            expected_receiver_key_id=receiver_public_key_id,
        )
    except ValueError as exc:
        print(f"invalid checkpoint witness receipt input: {exc}", file=sys.stderr)
        return 2

    report["receipt_file"] = str(receipt_path)
    report["witness_public_key_id"] = witness_public_key_id
    report["checkpoint_file"] = (
        str(Path(args.checkpoint.strip()).expanduser())
        if args.checkpoint.strip()
        else None
    )
    report["checkpoint_valid"] = None
    report["checkpoint_matches_witness"] = None
    checkpoint_errors: list[str] = []
    if checkpoint_doc is not None and receiver_public_key is not None:
        checkpoint_report = receiver.verify_alert_receiver_checkpoint(
            checkpoint_doc, receiver_public_key, receiver_public_key_id
        )
        report["checkpoint_valid"] = checkpoint_report["valid"]
        if not checkpoint_report["valid"]:
            checkpoint_errors.extend(checkpoint_report["errors"])
        matches = bool(
            checkpoint_report["valid"]
            and checkpoint_report["checkpoint_sha256"] == report["checkpoint_sha256"]
            and checkpoint_report["records"] == report["checkpoint_records"]
            and checkpoint_report["last_seq"] == report["checkpoint_last_seq"]
            and checkpoint_report["accepted"] == report["checkpoint_accepted"]
            and checkpoint_report["duplicates"] == report["checkpoint_duplicates"]
            and checkpoint_report["head_hash"] == report["checkpoint_head_hash"]
            and checkpoint_report["updated_at"] == report["checkpoint_updated_at"]
            and checkpoint_report["receiver_key_id"] == report["receiver_key_id"]
        )
        report["checkpoint_matches_witness"] = matches
        if not matches:
            checkpoint_errors.append(
                "receiver checkpoint does not exactly match witness-anchored checkpoint"
            )
    report["errors"] = list(report["errors"]) + [
        error
        for error in checkpoint_errors
        if error not in report["errors"]
    ]
    report["valid"] = bool(
        report["valid"]
        and report["checkpoint_valid"] is not False
        and report["checkpoint_matches_witness"] is not False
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