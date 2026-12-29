#!/usr/bin/env python3
"""FramePilot 信任集信封签名密钥信任根离线签名 CLI（v0.5.62）。

用途：加载并校验信任根 JSON（active/previous_public_only/revoked），由独立
钉扎的信任根 Ed25519 私钥签发离线签名文档，绑定信任根规范 SHA-256，供
`monitor_alert_receiver.py`
（`--witness-set-policy-trust-bundle-trust-config-signature ...`）与离线核验 CLI 使用。

退出码：0 签发成功；2 信任根、私钥或参数非法。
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
        description="为 FramePilot 信任集信封签名密钥信任根签发 Ed25519 离线签名文档"
    )
    parser.add_argument(
        "--trust-config",
        required=True,
        help="信任根 JSON 路径（active/previous_public_only/revoked）",
    )
    parser.add_argument(
        "--private-key",
        required=True,
        help="钉扎的信任根 Ed25519 私钥 PEM 路径",
    )
    parser.add_argument(
        "--out", default="", help="可选：签名文档 JSON 输出路径；默认打印到 stdout"
    )
    args = parser.parse_args(argv)
    try:
        root_key, root_key_id = monitor._load_ed25519_signing_key(
            args.private_key.strip(), "witness set policy trust bundle trust root"
        )
        signature_doc = (
            receiver.build_witness_set_policy_trust_bundle_trust_config_signature(
                args.trust_config.strip(), root_key, root_key_id
            )
        )
    except (ValueError, OSError) as exc:
        print(
            "invalid witness set policy trust bundle trust config signature "
            f"configuration: {exc}",
            file=sys.stderr,
        )
        return 2
    text = json.dumps(signature_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.out.strip():
        out_path = Path(args.out.strip()).expanduser()
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(text, encoding="utf-8")
    else:
        print(json.dumps(signature_doc, ensure_ascii=False, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())