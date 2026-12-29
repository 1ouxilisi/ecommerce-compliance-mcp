#!/usr/bin/env python3
"""FramePilot 多见证集合策略签名 CLI（v0.5.62）。

用途：校验多见证集合配置并生成由策略 Ed25519 私钥签名的策略信封 JSON。
策略信封绑定配置文档规范 SHA-256、policy_id 与单调递增 policy_sequence，
供 `monitor_alert_receiver.py --witness-set-policy ...` 与离线核验 CLI 使用。

退出码：0 签发成功；2 配置、私钥或参数非法。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="为 FramePilot 多见证集合配置签发 Ed25519 策略信封"
    )
    parser.add_argument(
        "--config",
        required=True,
        help="多见证集合 JSON 配置路径（需满足严格多数法定人数）",
    )
    parser.add_argument(
        "--private-key",
        required=True,
        help="策略签名 Ed25519 私钥 PEM 路径",
    )
    parser.add_argument(
        "--policy-id",
        required=True,
        help="策略标识（非空、长度不超过 256）",
    )
    parser.add_argument(
        "--sequence",
        required=True,
        help="策略序列号（正整数，用于持久化状态防回滚）",
    )
    parser.add_argument(
        "--issued-at",
        default="",
        help="可选：策略签发时间（ISO-8601 UTC）；默认当前 UTC 时间",
    )
    parser.add_argument("--out", default="", help="可选：策略 JSON 输出路径；默认打印到 stdout")
    args = parser.parse_args(argv)
    try:
        try:
            sequence = int(args.sequence.strip())
        except ValueError as exc:
            raise ValueError("--sequence must be a positive integer") from exc
        if sequence < 1:
            raise ValueError("--sequence must be a positive integer")
        private_key, key_id = monitor._load_ed25519_signing_key(
            args.private_key.strip(), "witness set policy"
        )
        policy = receiver.build_witness_set_policy(
            args.config.strip(),
            args.policy_id.strip(),
            sequence,
            private_key,
            key_id,
            issued_at=args.issued_at.strip() or None,
        )
    except (ValueError, OSError) as exc:
        print(f"invalid witness set policy configuration: {exc}", file=sys.stderr)
        return 2
    text = json.dumps(policy, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.out.strip():
        out_path = Path(args.out.strip()).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    else:
        print(json.dumps(policy, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())