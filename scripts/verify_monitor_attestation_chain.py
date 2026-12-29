#!/usr/bin/env python3
"""FramePilot 透明日志监控证明链离线校验 CLI（v0.5.44）。

用途：对调度器输出的连续监控证明 `monitor_%06d.attestation.json` 与其配套
`monitor_%06d.json` 做整链校验：
- 每份证明均通过 Ed25519 签名、key_id、报告摘要、声明与期望绑定校验；
- 证明序号从 `--start-sequence`（默认 1）开始连续递增，且每份证明的
  `previous_attestation_sha256` 等于上一份证明（含签名）的规范 JSON SHA-256；
- 文件名编号必须与证明内 `attestation_sequence` 一致；
- 整链所有报告均须为有效且多镜像一致的监控报告。

退出码：0 整链有效；1 链断裂、签名/摘要/声明/报告校验失败；2 输入或配置非法。
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

try:
    import external_anchor as anchor
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import transparency_log_monitor as monitor

FILE_RE = re.compile(r"^monitor_(\d{6})\.attestation\.json$")


def _invalid(message: str) -> int:
    print(f"invalid monitor attestation chain input: {message}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 FramePilot 透明日志监控证明序列链"
    )
    parser.add_argument(
        "--directory",
        required=True,
        help="包含 monitor_%%06d.attestation.json 的证明目录",
    )
    parser.add_argument(
        "--public-key",
        required=True,
        help="钉扎的监控证明 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--report-dir",
        default="",
        help="可选：监控报告目录（默认与 --directory 相同）",
    )
    parser.add_argument(
        "--start-sequence",
        type=int,
        default=1,
        help="可选：期望的首份证明序号（默认 1）",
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
    parser.add_argument("--out", default="", help="可选：校验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    if args.start_sequence < 1:
        return _invalid("--start-sequence must be a positive integer")
    directory = Path(args.directory).expanduser()
    if not directory.is_dir():
        return _invalid(f"attestation directory not found: {directory}")
    report_dir = (
        Path(args.report_dir).expanduser()
        if args.report_dir.strip()
        else directory
    )
    if not report_dir.is_dir():
        return _invalid(f"report directory not found: {report_dir}")
    expected_log_id = args.expect_log_id.strip()
    if expected_log_id and not anchor.LOG_ID_RE.fullmatch(expected_log_id):
        return _invalid("--expect-log-id malformed")
    expected_key_id = args.expect_checkpoint_key_id.strip()
    if expected_key_id and not anchor.KEY_ID_RE.fullmatch(expected_key_id):
        return _invalid("--expect-checkpoint-key-id malformed")
    try:
        public_key, public_key_id = anchor.load_log_public_key(
            args.public_key.strip()
        )
    except (ValueError, OSError) as exc:
        return _invalid(str(exc))

    paths = sorted(
        p
        for p in directory.iterdir()
        if p.is_file()
        and p.name.startswith("monitor_")
        and p.name.endswith(".attestation.json")
    )
    if not paths:
        return _invalid("no monitor_*.attestation.json files found")

    entries: list[dict[str, Any]] = []
    for attestation_path in paths:
        match = FILE_RE.fullmatch(attestation_path.name)
        if not match:
            return _invalid(
                f"attestation filename does not match monitor_%%06d.attestation.json: {attestation_path.name}"
            )
        try:
            att_doc = monitor.load_monitor_attestation(attestation_path)
        except (ValueError, OSError) as exc:
            return _invalid(f"{attestation_path.name}: {exc}")
        if "attestation_sequence" not in att_doc:
            return _invalid(
                f"{attestation_path.name}: chain fields unavailable (attestation_version=1)"
            )
        report_name = attestation_path.name[: -len(".attestation.json")] + ".json"
        report_path = report_dir / report_name
        try:
            report_doc = json.loads(report_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            return _invalid(f"failed to load paired report {report_path.name}: {exc}")
        if not isinstance(report_doc, dict):
            return _invalid(f"paired report {report_path.name} must be a JSON object")
        entries.append(
            {
                "attestation_path": attestation_path,
                "report_path": report_path,
                "att_doc": att_doc,
                "report_doc": report_doc,
                "file_index": int(match.group(1)),
            }
        )

    files_out: list[dict[str, Any]] = []
    top_errors: list[str] = []
    previous_doc: dict[str, Any] | None = None
    previous_sequence: int | None = None
    chain_linked = True
    all_signatures_valid = True
    all_reports_valid = True
    all_claims_valid = True
    all_items_valid = True
    last_chain_sha: str | None = None

    for index, entry in enumerate(entries):
        att_doc = entry["att_doc"]
        sequence = att_doc["attestation_sequence"]
        expected_sequence = args.start_sequence + index
        local_errors: list[str] = []
        if sequence != expected_sequence:
            local_errors.append(
                f"attestation sequence {sequence} does not match expected {expected_sequence}"
            )
        if entry["file_index"] != sequence:
            local_errors.append(
                f"filename index {entry['file_index']} does not match attestation_sequence {sequence}"
            )
        check = monitor.verify_monitor_attestation(
            att_doc,
            public_key,
            public_key_id,
            expected_log_id=expected_log_id or None,
            expected_checkpoint_key_id=expected_key_id or None,
            report_doc=entry["report_doc"],
            expected_sequence=expected_sequence,
            previous_attestation_doc=previous_doc,
        )
        local_errors.extend(check["errors"])
        if index == 0:
            if sequence != args.start_sequence:
                chain_linked = False
            if args.start_sequence == 1:
                if check["chain_valid"] is not True:
                    chain_linked = False
            elif check["previous_attestation_sha256"] is None:
                chain_linked = False
        else:
            if previous_sequence is None or sequence != previous_sequence + 1:
                chain_linked = False
            if check["previous_attestation_sha_matches"] is not True:
                chain_linked = False
        item_valid = bool(check["valid"] and not local_errors)
        all_signatures_valid = all_signatures_valid and bool(check["signature_valid"])
        all_claims_valid = all_claims_valid and bool(check["claims_valid"])
        all_reports_valid = all_reports_valid and bool(
            check["report_sha_matches"] and check["claims_valid"]
        )
        all_items_valid = all_items_valid and item_valid
        if local_errors:
            top_errors.extend(f"{entry['attestation_path'].name}: {e}" for e in local_errors)
        files_out.append(
            {
                "attestation_file": entry["attestation_path"].name,
                "report_file": entry["report_path"].name,
                "attestation_sequence": sequence,
                "valid": item_valid,
                "signature_valid": check["signature_valid"],
                "key_id_matches": check["key_id_matches"],
                "report_sha_matches": check["report_sha_matches"],
                "claims_valid": check["claims_valid"],
                "previous_attestation_sha_matches": check[
                    "previous_attestation_sha_matches"
                ],
                "chain_valid": check["chain_valid"],
                "errors": local_errors,
            }
        )
        previous_doc = att_doc
        previous_sequence = sequence
        last_chain_sha = monitor.monitor_attestation_sha256(att_doc)

    valid = bool(
        chain_linked
        and all_signatures_valid
        and all_reports_valid
        and all_claims_valid
        and all_items_valid
        and not top_errors
    )
    if not chain_linked and not top_errors:
        top_errors.append("monitor attestation chain linkage invalid")
    result: dict[str, Any] = {
        "chain_verification_version": 1,
        "chain_verification_type": "frame_pilot_transparency_monitor_attestation_chain",
        "valid": valid,
        "directory": str(directory),
        "report_dir": str(report_dir),
        "attestation_count": len(entries),
        "first_sequence": entries[0]["att_doc"]["attestation_sequence"],
        "last_sequence": entries[-1]["att_doc"]["attestation_sequence"],
        "chain_linked": chain_linked,
        "all_signatures_valid": all_signatures_valid,
        "all_reports_valid": all_reports_valid,
        "all_claims_valid": all_claims_valid,
        "last_attestation_sha256": last_chain_sha,
        "files": files_out,
        "errors": top_errors,
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        try:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write chain report: {exc}", file=sys.stderr)
            return 2
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())