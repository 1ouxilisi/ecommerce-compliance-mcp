#!/usr/bin/env python3
"""FramePilot 透明日志监控签名告警信封离线验签 CLI（v0.5.45）。

用途：独立验证 `transparency_log_monitor.py --alert-webhook` 发送的 Ed25519
签名告警信封，不依赖监控主机或 webhook 接收端：
- 严格校验告警记录与信封结构；
- 校验信封签名、签名者 key_id 与告警规范 JSON 摘要；
- 可选按外部固定值比对 alert_sha256、log_id 与 exit_code。

退出码：0 信封有效；1 签名/摘要/期望值校验失败；2 输入结构或公钥非法。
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
        description="离线校验 FramePilot 透明日志监控签名告警信封"
    )
    parser.add_argument("--envelope", required=True, help="签名告警信封 JSON 路径")
    parser.add_argument(
        "--public-key",
        required=True,
        help="钉扎的告警签名 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--expect-alert-sha256",
        default="",
        help="可选：期望的告警规范 JSON SHA-256（64 位小写 hex）",
    )
    parser.add_argument(
        "--expect-log-id",
        default="",
        help="可选：期望的告警 log_id",
    )
    parser.add_argument(
        "--expect-exit-code",
        type=int,
        default=None,
        help="可选：期望的告警 exit_code（1 或 2）",
    )
    parser.add_argument("--out", default="", help="可选：校验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    envelope_path = Path(args.envelope.strip()).expanduser()
    try:
        try:
            raw = envelope_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise ValueError(f"failed to read monitor alert envelope: {exc}") from exc
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"invalid JSON in monitor alert envelope: {exc.msg}"
            ) from exc
        monitor.validate_monitor_alert_envelope(doc)
        public_key, public_key_id = anchor.load_log_public_key(
            args.public_key.strip()
        )
    except (ValueError, OSError) as exc:
        print(f"invalid monitor alert envelope input: {exc}", file=sys.stderr)
        return 2

    expected_sha = args.expect_alert_sha256.strip()
    if expected_sha and not HEX64_RE.fullmatch(expected_sha):
        print(
            "invalid monitor alert envelope input: --expect-alert-sha256 must be 64 lowercase hex characters",
            file=sys.stderr,
        )
        return 2
    expected_log_id = args.expect_log_id.strip()
    if expected_log_id and not anchor.LOG_ID_RE.fullmatch(expected_log_id):
        print(
            "invalid monitor alert envelope input: --expect-log-id malformed",
            file=sys.stderr,
        )
        return 2
    if args.expect_exit_code is not None and args.expect_exit_code not in (1, 2):
        print(
            "invalid monitor alert envelope input: --expect-exit-code must be 1 or 2",
            file=sys.stderr,
        )
        return 2

    try:
        check = monitor.verify_monitor_alert_envelope(
            doc,
            public_key,
            public_key_id,
            expected_alert_sha256=expected_sha or None,
            expected_log_id=expected_log_id or None,
            expected_exit_code=args.expect_exit_code,
        )
    except ValueError as exc:
        print(f"invalid monitor alert envelope input: {exc}", file=sys.stderr)
        return 2

    alert = doc["alert"]
    result: dict[str, Any] = {
        "valid": check["valid"],
        "envelope_file": str(envelope_path),
        "envelope_version": doc["envelope_version"],
        "envelope_type": doc["envelope_type"],
        "signature_valid": check["signature_valid"],
        "key_id_matches": check["key_id_matches"],
        "alert_sha256_matches": check["alert_sha256_matches"],
        "alert_valid": check["alert_valid"],
        "alert_sha256": check["alert_sha256"],
        "computed_alert_sha256": check["computed_alert_sha256"],
        "sender_key_id": check["sender_key_id"],
        "alerted_at": alert["alerted_at"],
        "severity": alert["severity"],
        "exit_code": alert["exit_code"],
        "log_id": alert["log_id"],
        "report_valid": alert["report_valid"],
        "report_sha256": alert["report_sha256"],
        "report_file": alert["report_file"],
        "error_count": alert["error_count"],
        "state_updated": alert["state_updated"],
        "errors": check["errors"],
    }
    rendered = json.dumps(result, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        try:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 2
    return 0 if check["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())