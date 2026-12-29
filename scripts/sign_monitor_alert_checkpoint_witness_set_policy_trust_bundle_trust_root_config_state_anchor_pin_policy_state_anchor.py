#!/usr/bin/env python3
"""FramePilot 锚钉扎策略状态外部签名锚离线签发 CLI（v0.5.62）。

用途：加载并校验根公钥策略配置 JSON、根私钥与部署级锚钉扎策略 JSON，
构建锚钉扎策略状态外部签名锚（固化 `min_pin_policy_sequence` 与
`pin_policy_sha256` 地板），并由根钥私钥签发离线签名。

可选通过 `--anchor-sequence`、`--previous-anchor` 生成带
`previous_anchor_sha256` 的锚序列链，并通过 `--anchor-state-out` 输出
对应的持久化锚防回滚初始状态文件。

策略文档中的 `require_active_root=true` 会自动要求签发根钥为 active；
也可显式通过 `--require-active-root` 强制要求。

供 `monitor_alert_receiver.py`（`--...-state-anchor` + `...-state-anchor-signature`
+ `...-state-anchor-state`）与 `verify_monitor_alert_checkpoint_witness_set.py` 使用。

退出码：0 签发成功；2 根配置、策略、私钥或参数非法（不写任何产物）。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

try:
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import monitor_alert_receiver as receiver
    import transparency_log_monitor as monitor


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "为 FramePilot 锚钉扎策略状态生成外部签名锚 JSON 与 Ed25519 离线签名"
        )
    )
    parser.add_argument(
        "--root-config",
        required=True,
        help="根公钥策略配置 JSON 路径（active/previous_public_only/revoked）",
    )
    parser.add_argument(
        "--private-key",
        required=True,
        help="签发策略状态锚的根 Ed25519 私钥 PEM 路径",
    )
    parser.add_argument(
        "--pin-policy",
        required=True,
        help="被锚定的部署级锚钉扎策略 JSON 路径",
    )
    parser.add_argument(
        "--require-active-root",
        action="store_true",
        help="要求签发根钥必须是 active 根钥（策略 require_active_root=true 时自动开启）",
    )
    parser.add_argument(
        "--updated-at",
        default="",
        help="可选：锚 updated_at 时间戳（ISO-8601 UTC，默认当前时间）",
    )
    parser.add_argument(
        "--anchor-sequence",
        type=int,
        default=None,
        help="可选：锚序列号（正整数；序号 1 前序摘要为 null，>1 需配合 --previous-anchor）",
    )
    parser.add_argument(
        "--previous-anchor",
        default="",
        help="可选：前序策略状态外部锚 JSON（生成链式锚时必填）",
    )
    parser.add_argument(
        "--anchor-out",
        required=True,
        help="策略状态外部锚 JSON 输出路径",
    )
    parser.add_argument(
        "--signature-out",
        required=True,
        help="策略状态外部锚离线签名 JSON 输出路径",
    )
    parser.add_argument(
        "--anchor-state-out",
        default="",
        help="可选：输出与链式策略状态锚对应的持久化锚初始状态 JSON",
    )
    args = parser.parse_args(argv)
    try:
        root_config = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            args.root_config.strip()
        )
        root_key, root_key_id = monitor._load_ed25519_signing_key(
            args.private_key.strip(),
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor",
        )
        pin_policy = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            args.pin_policy.strip()
        )
        if args.previous_anchor.strip() and args.anchor_sequence is None:
            raise ValueError("--previous-anchor requires --anchor-sequence")
        if args.anchor_state_out.strip() and args.anchor_sequence is None:
            raise ValueError("--anchor-state-out requires --anchor-sequence")
        previous_anchor = None
        if args.previous_anchor.strip():
            previous_anchor = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
                args.previous_anchor.strip()
            )
        effective_require_active_root = bool(
            args.require_active_root or pin_policy["require_active_root"]
        )
        anchor_doc, signature_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            pin_policy,
            root_key,
            root_key_id,
            updated_at=args.updated_at.strip() or None,
            anchor_sequence=args.anchor_sequence,
            previous_anchor=previous_anchor,
        )
        report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
            anchor_doc,
            signature_doc,
            root_config,
            require_active_root=effective_require_active_root,
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor signature invalid: "
                + "; ".join(report["errors"][:5])
            )
    except (ValueError, OSError) as exc:
        print(
            "invalid witness set policy trust bundle trust root config state anchor "
            f"pin policy state anchor configuration: {exc}",
            file=sys.stderr,
        )
        return 2
    anchor_path = Path(args.anchor_out.strip()).expanduser()
    signature_path = Path(args.signature_out.strip()).expanduser()
    anchor_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    anchor_path.write_text(
        json.dumps(anchor_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    signature_path.write_text(
        json.dumps(signature_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    anchor_state_path: Path | None = None
    anchor_state_doc: dict[str, Any] | None = None
    if args.anchor_state_out.strip():
        anchor_state_path = Path(args.anchor_state_out.strip()).expanduser()
        anchor_state_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            anchor_doc,
            updated_at=args.updated_at.strip() or None,
        )
        anchor_state_path.parent.mkdir(parents=True, exist_ok=True)
        anchor_state_path.write_text(
            json.dumps(
                anchor_state_doc, ensure_ascii=False, indent=2, sort_keys=True
            )
            + "\n",
            encoding="utf-8",
        )
    print(
        json.dumps(
            {
                "anchor_file": str(anchor_path),
                "signature_file": str(signature_path),
                "anchor_state_file": (
                    str(anchor_state_path) if anchor_state_path is not None else None
                ),
                "anchor_version": anchor_doc["anchor_version"],
                "anchor_sequence": anchor_doc.get("anchor_sequence"),
                "previous_anchor_sha256": anchor_doc.get(
                    "previous_anchor_sha256"
                ),
                "min_pin_policy_sequence": anchor_doc["min_pin_policy_sequence"],
                "pin_policy_sha256": anchor_doc["pin_policy_sha256"],
                "anchor_sha256": anchor_doc["anchor_sha256"],
                "anchor_state_sequence": (
                    anchor_state_doc["anchor_sequence"]
                    if anchor_state_doc is not None
                    else None
                ),
                "anchor_state_sha256": (
                    anchor_state_doc["state_sha256"]
                    if anchor_state_doc is not None
                    else None
                ),
                "require_active_root": effective_require_active_root,
                "signer_key_id": signature_doc["signer_key_id"],
                "signature_sha256": monitor._sha256_doc(signature_doc),
                "valid": True,
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())