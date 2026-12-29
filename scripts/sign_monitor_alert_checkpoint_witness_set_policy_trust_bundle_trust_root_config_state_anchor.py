#!/usr/bin/env python3
"""FramePilot 根策略配置防回滚状态外部锚离线签名 CLI（v0.5.62）。

用途：加载并校验带序列链（`root_config_sequence` / `previous_root_config_sha256`）
的根公钥策略配置 JSON，生成外部最低序号锚文档（`min_root_config_sequence`、
`root_config_sha256`、`active_key_id` 与 `anchor_sha256`），并由根钥私钥签发
离线签名文档，供 `monitor_alert_receiver.py`
（`--witness-set-policy-trust-bundle-trust-root-state-anchor` +
`--witness-set-policy-trust-bundle-trust-root-state-anchor-signature`）与
`verify_monitor_alert_checkpoint_witness_set.py` 使用。

v0.5.58 起可选通过 `--anchor-sequence N` 与 `--previous-anchor <json>`
生成外部锚序列链（`anchor_sequence` + `previous_anchor_sha256`），并可通过
`--anchor-state-out <json>` 输出对应的持久化锚防回滚状态，供接收端
`--witness-set-policy-trust-bundle-trust-root-state-anchor-state` 使用。

v0.5.59 起可选通过 `--require-active-root` 要求签发私钥对应当前 active 根钥，
拒绝 previous_public_only 与 revoked 根钥。

退出码：0 签发成功；2 根配置、前序锚、私钥或参数非法。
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
            "为 FramePilot 根公钥策略配置防回滚状态生成外部最低序号锚与 Ed25519 离线签名"
        )
    )
    parser.add_argument(
        "--root-config",
        required=True,
        help="带序列链的根公钥策略配置 JSON 路径（active/previous_public_only/revoked）",
    )
    parser.add_argument(
        "--private-key",
        required=True,
        help="签发锚的根 Ed25519 私钥 PEM 路径",
    )
    parser.add_argument(
        "--anchor-out",
        required=True,
        help="外部锚 JSON 输出路径",
    )
    parser.add_argument(
        "--signature-out",
        required=True,
        help="外部锚离线签名 JSON 输出路径",
    )
    parser.add_argument(
        "--anchor-sequence",
        type=int,
        default=None,
        help="可选：外部锚链序号（正整数；省略时生成 v0.5.57 兼容未链接锚）",
    )
    parser.add_argument(
        "--previous-anchor",
        default="",
        help="可选：前序外部锚 JSON 路径（序列 >1 必填，序列须为当前序号-1 且地板不得回退）",
    )
    parser.add_argument(
        "--anchor-state-out",
        default="",
        help="可选：输出与新锚匹配的持久化锚防回滚状态 JSON（需配合 --anchor-sequence）",
    )
    parser.add_argument(
        "--require-active-root",
        action="store_true",
        help="可选：要求签发根钥必须是根公钥策略配置中的 active 根钥，拒绝 previous_public_only 与 revoked",
    )
    args = parser.parse_args(argv)
    try:
        root_config = receiver.load_witness_set_policy_trust_bundle_trust_root_config(
            args.root_config.strip()
        )
        root_key, root_key_id = monitor._load_ed25519_signing_key(
            args.private_key.strip(),
            "witness set policy trust bundle trust root config state anchor",
        )
        previous_anchor = None
        if args.previous_anchor.strip():
            previous_anchor = receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                args.previous_anchor.strip()
            )
        anchor_doc, signature_doc = (
            receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                root_config,
                root_key,
                root_key_id,
                anchor_sequence=args.anchor_sequence,
                previous_anchor=previous_anchor,
            )
        )
        anchor_state_doc = None
        if args.anchor_state_out.strip():
            anchor_state_doc = receiver.build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                anchor_doc
            )
        report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
            anchor_doc,
            signature_doc,
            root_config,
            require_active_root=bool(args.require_active_root),
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                "signature invalid: " + "; ".join(report["errors"][:5])
            )
    except (ValueError, OSError) as exc:
        print(
            "invalid witness set policy trust bundle trust root config state "
            f"anchor configuration: {exc}",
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
    anchor_state_path = None
    if anchor_state_doc is not None:
        anchor_state_path = Path(args.anchor_state_out.strip()).expanduser()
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
                "anchor_sequence": anchor_doc.get("anchor_sequence"),
                "previous_anchor_sha256": anchor_doc.get("previous_anchor_sha256"),
                "min_root_config_sequence": anchor_doc["min_root_config_sequence"],
                "root_config_sha256": anchor_doc["root_config_sha256"],
                "active_key_id": anchor_doc["active_key_id"],
                "anchor_sha256": anchor_doc["anchor_sha256"],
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