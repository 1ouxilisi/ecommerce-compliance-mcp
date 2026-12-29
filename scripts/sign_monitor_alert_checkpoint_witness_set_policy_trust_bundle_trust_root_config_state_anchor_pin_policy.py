#!/usr/bin/env python3
"""FramePilot 部署级锚钉扎策略离线签名 CLI（v0.5.62）。

用途：加载并校验根公钥策略配置 JSON，构建部署级锚钉扎策略文档
（固定 `require_active_root`、`anchor_min_sequence` 与可选
`anchor_expect_sha256`），并由根钥私钥签发离线签名；可通过
`--pin-policy-state-out` 输出对应的持久化防回滚状态。

政策文档带 `pin_policy_sequence` 与 `previous_pin_policy_sha256` 序列链，
供 `monitor_alert_receiver.py`
（`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy` +
`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature` +
`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state`）
与 `verify_monitor_alert_checkpoint_witness_set.py` 使用。

退出码：0 签发成功；2 根配置、前序策略、私钥或参数非法（不写任何产物）。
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
        description=(
            "为 FramePilot 部署级外部锚钉扎生成签名策略文档、Ed25519 离线签名"
            "与可选持久化防回滚状态"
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
        help="签发策略的根 Ed25519 私钥 PEM 路径",
    )
    parser.add_argument(
        "--pin-policy-sequence",
        required=True,
        type=int,
        help="锚钉扎策略链序号（正整数）",
    )
    parser.add_argument(
        "--previous-pin-policy",
        default="",
        help="前序锚钉扎策略 JSON 路径（序号 >1 必填，序列须为当前序号-1）",
    )
    parser.add_argument(
        "--anchor-min-sequence",
        required=True,
        type=int,
        help="策略固化的最低链式锚序号（正整数）",
    )
    parser.add_argument(
        "--anchor-expect-sha256",
        default="",
        help="可选：策略固化的精确锚摘要（64 位小写十六进制）",
    )
    parser.add_argument(
        "--require-active-root",
        action="store_true",
        help="将策略 require_active_root 设为 true，并要求签发根钥必须是 active 根钥",
    )
    parser.add_argument(
        "--pin-policy-out",
        required=True,
        help="锚钉扎策略 JSON 输出路径",
    )
    parser.add_argument(
        "--signature-out",
        required=True,
        help="锚钉扎策略离线签名 JSON 输出路径",
    )
    parser.add_argument(
        "--pin-policy-state-out",
        default="",
        help="可选：输出与策略匹配的持久化防回滚状态 JSON 路径",
    )
    args = parser.parse_args(argv)
    try:
        root_config = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            args.root_config.strip()
        )
        root_key, root_key_id = monitor._load_ed25519_signing_key(
            args.private_key.strip(),
            "witness set policy trust bundle trust root config state anchor pin policy",
        )
        previous_policy = None
        if args.previous_pin_policy.strip():
            previous_policy = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                args.previous_pin_policy.strip()
            )
        expect_sha256 = args.anchor_expect_sha256.strip() or None
        policy_doc, signature_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            root_config,
            root_key,
            root_key_id,
            pin_policy_sequence=args.pin_policy_sequence,
            require_active_root=bool(args.require_active_root),
            anchor_min_sequence=args.anchor_min_sequence,
            anchor_expect_sha256=expect_sha256,
            previous_pin_policy=previous_policy,
        )
        state_doc = None
        if args.pin_policy_state_out.strip():
            state_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                policy_doc
            )
        report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
            policy_doc,
            signature_doc,
            root_config,
            require_active_root=bool(args.require_active_root),
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy signature invalid: " + "; ".join(report["errors"][:5])
            )
    except (ValueError, OSError) as exc:
        print(
            "invalid witness set policy trust bundle trust root config state anchor "
            f"pin policy configuration: {exc}",
            file=sys.stderr,
        )
        return 2
    policy_path = Path(args.pin_policy_out.strip()).expanduser()
    signature_path = Path(args.signature_out.strip()).expanduser()
    policy_path.parent.mkdir(parents=True, exist_ok=True)
    signature_path.parent.mkdir(parents=True, exist_ok=True)
    policy_path.write_text(
        json.dumps(policy_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    signature_path.write_text(
        json.dumps(signature_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    state_path = None
    if state_doc is not None:
        state_path = Path(args.pin_policy_state_out.strip()).expanduser()
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(
            json.dumps(state_doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
    print(
        json.dumps(
            {
                "pin_policy_file": str(policy_path),
                "signature_file": str(signature_path),
                "pin_policy_state_file": (
                    str(state_path) if state_path is not None else None
                ),
                "pin_policy_sequence": policy_doc["pin_policy_sequence"],
                "previous_pin_policy_sha256": policy_doc[
                    "previous_pin_policy_sha256"
                ],
                "require_active_root": policy_doc["require_active_root"],
                "anchor_min_sequence": policy_doc["anchor_min_sequence"],
                "anchor_expect_sha256": policy_doc["anchor_expect_sha256"],
                "pin_policy_sha256": policy_doc["pin_policy_sha256"],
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