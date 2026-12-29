#!/usr/bin/env python3
"""FramePilot 多见证回执集合离线核验 CLI（v0.5.62）。

用途：独立核验由 `scripts/monitor_alert_receiver.py --witness-set-config ... --witness-receipt-dir ...`
持久化的多见证回执集合：
- 按钉扎配置逐份验证见证回执结构、receipt_sha256、Ed25519 签名、witness_key_id 与 witness_id；
- 要求有效见证回执达到配置的严格多数法定人数；
- 要求所有有效回执绑定完全相同的接收检查点快照；
- 可选使用钉扎的接收方公钥验证接收方检查点签名，并核对所有有效回执与检查点精确一致；
- 可选使用钉扎的策略公钥或策略签名密钥信任集验证多见证集合 Ed25519 策略签名；
- v0.5.62：支持策略状态外部锚序列链与持久化锚防回滚状态校验
  （`--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state`），
  拒绝把状态锚整体回放到旧合法锚；
- v0.5.61：支持锚钉扎策略状态外部签名锚校验
  （`--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` +
  `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature`），
  拒绝策略状态回滚、策略序号低于地板与地板处分叉；
- v0.5.60：支持部署级外部锚钉扎策略签名与持久化防回滚状态校验
  （`--policy-trust-bundle-trust-root-state-anchor-pin-policy` +
  `--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature` +
  `--policy-trust-bundle-trust-root-state-anchor-pin-policy-state`），
  将严格 active、最低锚序号与锚摘要钉扎固化为根钥签名策略并拒绝回滚与分叉；
- v0.5.60：支持部署级锚钉扎策略离线签名与持久化防回滚状态
  （`--policy-trust-bundle-trust-root-state-anchor-pin-policy` 及其
  `-signature`、`-state`），拒绝签名无效、回滚、分叉、跳号与前序失配；
- v0.5.59：严格 active 根钥开关同时校验外部锚签名者必须为 active；
  新增部署级锚钉扎（`--policy-trust-bundle-trust-root-state-anchor-min-sequence`
  与 `--policy-trust-bundle-trust-root-state-anchor-expect-sha256`），拒绝低序号、
  未链接锚与摘要失配；
- v0.5.58：支持外部签名锚序列链（`anchor_sequence` +
  `previous_anchor_sha256`）与持久化锚状态校验
  （`--policy-trust-bundle-trust-root-state-anchor-state`），拒绝锚回滚、分叉、
  跳号、前序摘要失配与锚地板回退；
- v0.5.57：支持根公钥策略配置防回滚状态外部签名锚校验
  （`--policy-trust-bundle-trust-root-state-anchor` +
  `--policy-trust-bundle-trust-root-state-anchor-signature`）；
- v0.5.56：支持根公钥策略配置序列链与防回滚状态校验
  （`--policy-trust-bundle-trust-root-state` + 带 `root_config_sequence` /
  `previous_root_config_sha256` 的根配置）；
- v0.5.54：支持信任根文件的 Ed25519 离线签名与钉扎根公钥校验
  （`--policy-trust-bundle-trust-config-signature` +
  `--policy-trust-bundle-trust-root-public-key`，可重复），绑定信任根摘要；
- v0.5.53：支持以信封签名密钥多公钥信任根（`--policy-trust-bundle-trust-config`，
  active/previous_public_only/revoked）离线验证信任集信封，可选要求签名者必须为 active；
- v0.5.52：可选使用钉扎的信任集信封公钥验证策略签名密钥信任集离线签名信封，
  核对 trust_config_sha256 与 bundle_id/bundle_sequence。

退出码：0 全部核验通过；1 签名/摘要/绑定/法定人数/快照一致性/检查点校验失败；
2 配置、回执文件、检查点结构或公钥非法。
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


def _snapshot_tuple(
    checkpoint_sha256: str,
    data: dict[str, Any],
) -> tuple[Any, ...]:
    return (
        checkpoint_sha256,
        data["checkpoint_records"],
        data["checkpoint_last_seq"],
        data["checkpoint_accepted"],
        data["checkpoint_duplicates"],
        data["checkpoint_head_hash"],
        data["checkpoint_updated_at"],
        data["receiver_key_id"],
    )


def verify_witness_receipt_set(
    config: dict[str, Any],
    receipts_dir: Path,
    *,
    receiver_public_key: Any | None = None,
    receiver_public_key_id: str | None = None,
    checkpoint_doc: dict[str, Any] | None = None,
    checkpoint_label: str | None = None,
    policy_doc: dict[str, Any] | None = None,
    policy_public_key: Any | None = None,
    policy_public_key_id: str | None = None,
    policy_trust: dict[str, Any] | None = None,
    require_active_policy_signer: bool = False,
    expected_policy_id: str | None = None,
    expected_policy_sequence: int | None = None,
    policy_trust_bundle: dict[str, Any] | None = None,
    policy_trust_bundle_public_key: Any | None = None,
    policy_trust_bundle_public_key_id: str | None = None,
    policy_trust_bundle_trust: dict[str, Any] | None = None,
    require_active_policy_trust_bundle_signer: bool = False,
    policy_trust_bundle_trust_signature: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_keys: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_config: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_signature: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_state: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_min_sequence: int | None = None,
    policy_trust_bundle_trust_root_state_anchor_expect_sha256: str | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy_signature: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature: dict[str, Any] | None = None,
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state: dict[str, Any] | None = None,
    require_signed_policy_trust_bundle_trust_config: bool = False,
    require_active_policy_trust_bundle_trust_root: bool = False,
    expected_policy_trust_bundle_id: str | None = None,
    expected_policy_trust_bundle_sequence: int | None = None,
) -> dict[str, Any]:
    """核验多见证回执集合；假定配置/回执结构/检查点结构均已预校验。"""
    specs_by_id = {
        spec["witness_id"]: spec for spec in config["witnesses"]
    }
    quorum = int(config["quorum"])
    witness_total = int(config["witness_total"])
    receipt_files = sorted(
        path
        for path in receipts_dir.iterdir()
        if path.is_file() and path.suffix.lower() == ".json"
    )
    errors: list[str] = []
    policy_report: dict[str, Any] | None = None
    if policy_doc is not None:
        if policy_trust is not None:
            policy_report = receiver.verify_witness_set_policy_against_trust(
                policy_doc,
                policy_trust,
                expected_config_sha256=config["config_sha256"],
                expected_policy_id=expected_policy_id,
                expected_policy_sequence=expected_policy_sequence,
                require_active=require_active_policy_signer,
            )
        else:
            if policy_public_key is None or not policy_public_key_id:
                raise ValueError("policy verification requires policy public key and key id")
            policy_report = receiver.verify_witness_set_policy(
                policy_doc,
                policy_public_key,
                policy_public_key_id,
                expected_config_sha256=config["config_sha256"],
                expected_policy_id=expected_policy_id,
                expected_policy_sequence=expected_policy_sequence,
            )
        if not policy_report["valid"]:
            errors.extend(
                f"witness set policy: {item}" for item in policy_report["errors"][:5]
            )
    policy_trust_bundle_report: dict[str, Any] | None = None
    trust_config_signature_report: dict[str, Any] | None = None
    root_config_transition_report: dict[str, Any] | None = None
    root_state_anchor_report: dict[str, Any] | None = None
    root_state_anchor_pin_report: dict[str, Any] | None = None
    root_state_anchor_pin_policy_report: dict[str, Any] | None = None
    root_state_anchor_pin_policy_transition_report: dict[str, Any] | None = None
    root_state_anchor_pin_policy_state_anchor_report: dict[str, Any] | None = None
    root_state_anchor_pin_policy_state_anchor_transition_report: dict[str, Any] | None = None
    root_state_anchor_transition_report: dict[str, Any] | None = None
    if (
        policy_trust_bundle_trust_signature is not None
        or policy_trust_bundle_trust_root_keys is not None
        or policy_trust_bundle_trust_root_config is not None
        or policy_trust_bundle_trust_root_state is not None
        or policy_trust_bundle_trust_root_state_anchor is not None
        or policy_trust_bundle_trust_root_state_anchor_signature is not None
        or policy_trust_bundle_trust_root_state_anchor_state is not None
        or policy_trust_bundle_trust_root_state_anchor_min_sequence is not None
        or policy_trust_bundle_trust_root_state_anchor_expect_sha256 is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy_signature is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy_state is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature is not None
        or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state is not None
        or require_signed_policy_trust_bundle_trust_config
        or require_active_policy_trust_bundle_trust_root
    ) and (
        policy_trust_bundle is None or policy_trust_bundle_trust is None
    ):
        raise ValueError(
            "policy trust bundle trust config signature/root public keys/"
            "root config/root state/require signed trust config/require active "
            "trust root require policy trust bundle and policy trust bundle trust config"
        )
    if (
        policy_trust_bundle_trust_root_state_anchor_min_sequence is not None
        or policy_trust_bundle_trust_root_state_anchor_expect_sha256 is not None
    ) and (
        policy_trust_bundle_trust_root_state_anchor is None
        or policy_trust_bundle_trust_root_config is None
    ):
        raise ValueError(
            "policy trust bundle trust root state anchor pin requires trust root "
            "state anchor and trust root config"
        )
    if (
        policy_trust_bundle_trust_root_state_anchor_pin_policy_signature is not None
        and policy_trust_bundle_trust_root_state_anchor_pin_policy is None
    ):
        raise ValueError(
            "policy trust bundle trust root state anchor pin policy signature "
            "requires pin policy"
        )
    if (
        policy_trust_bundle_trust_root_state_anchor_pin_policy_state is not None
        and policy_trust_bundle_trust_root_state_anchor_pin_policy is None
    ):
        raise ValueError(
            "policy trust bundle trust root state anchor pin policy state requires "
            "pin policy"
        )
    effective_anchor_min_sequence = (
        policy_trust_bundle_trust_root_state_anchor_min_sequence
    )
    effective_anchor_expect_sha256 = (
        policy_trust_bundle_trust_root_state_anchor_expect_sha256
    )
    effective_require_active_root = bool(
        require_active_policy_trust_bundle_trust_root
    )
    if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None:
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            policy_trust_bundle_trust_root_state_anchor_pin_policy
        )
        if policy_trust_bundle_trust_root_state_anchor_pin_policy_signature is None:
            raise ValueError(
                "policy trust bundle trust root state anchor pin policy signature "
                "is required"
            )
        if policy_trust_bundle_trust_root_state_anchor_pin_policy_state is None:
            raise ValueError(
                "policy trust bundle trust root state anchor pin policy state is "
                "required"
            )
        if (
            policy_trust_bundle_trust_root_state_anchor is None
            or policy_trust_bundle_trust_root_config is None
            or policy_trust_bundle_trust_root_state is None
            or policy_trust_bundle_trust_root_state_anchor_state is None
        ):
            raise ValueError(
                "policy trust bundle trust root state anchor pin policy requires "
                "trust root state anchor, root state, anchor state and root config"
            )
        policy_doc_for_pin = policy_trust_bundle_trust_root_state_anchor_pin_policy
        if (
            effective_anchor_min_sequence is not None
            and effective_anchor_min_sequence
            != policy_doc_for_pin["anchor_min_sequence"]
        ):
            raise ValueError(
                "anchor min sequence pin conflicts with anchor pin policy "
                "anchor_min_sequence"
            )
        if (
            effective_anchor_expect_sha256 is not None
            and effective_anchor_expect_sha256
            != policy_doc_for_pin["anchor_expect_sha256"]
        ):
            raise ValueError(
                "anchor expect sha256 pin conflicts with anchor pin policy "
                "anchor_expect_sha256"
            )
        effective_anchor_min_sequence = policy_doc_for_pin["anchor_min_sequence"]
        effective_anchor_expect_sha256 = policy_doc_for_pin["anchor_expect_sha256"]
        if policy_doc_for_pin["require_active_root"]:
            effective_require_active_root = True
    if (
        policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
        is not None
        and policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        is None
    ):
        raise ValueError(
            "policy trust bundle trust root state anchor pin policy state anchor "
            "state requires state anchor"
        )
    if (
        policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
        is not None
        and policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        is None
    ):
        raise ValueError(
            "policy trust bundle trust root state anchor pin policy state anchor "
            "signature requires state anchor"
        )
    if (
        policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        is not None
    ):
        receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        )
        if (
            policy_trust_bundle_trust_root_state_anchor_pin_policy is None
        ):
            raise ValueError(
                "policy trust bundle trust root state anchor pin policy state anchor "
                "requires pin policy"
            )
        if (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
            is None
        ):
            raise ValueError(
                "policy trust bundle trust root state anchor pin policy state anchor "
                "signature is required"
            )
    if policy_trust_bundle is not None:
        if policy_doc is None or policy_trust is None:
            raise ValueError(
                "policy trust bundle requires policy and policy trust config"
            )
        if policy_trust_bundle_trust is not None and (
            policy_trust_bundle_public_key is not None
            or policy_trust_bundle_public_key_id
        ):
            raise ValueError(
                "policy trust bundle trust config cannot be combined with "
                "bundle public key"
            )
        if policy_trust_bundle_trust is None and (
            policy_trust_bundle_public_key is None
            or not policy_trust_bundle_public_key_id
        ):
            raise ValueError(
                "policy trust bundle verification requires bundle public key "
                "and key id or trust config"
            )
        if policy_trust_bundle_trust is not None:
            policy_trust_bundle_report = (
                receiver.verify_witness_set_policy_trust_bundle_against_trust(
                    policy_trust_bundle,
                    policy_trust_bundle_trust,
                    expected_trust_config_sha256=policy_trust["config_sha256"],
                    expected_bundle_id=expected_policy_trust_bundle_id,
                    expected_bundle_sequence=expected_policy_trust_bundle_sequence,
                    require_active=require_active_policy_trust_bundle_signer,
                )
            )
        else:
            policy_trust_bundle_report = (
                receiver.verify_witness_set_policy_trust_bundle(
                    policy_trust_bundle,
                    policy_trust_bundle_public_key,
                    policy_trust_bundle_public_key_id,
                    expected_trust_config_sha256=policy_trust["config_sha256"],
                    expected_bundle_id=expected_policy_trust_bundle_id,
                    expected_bundle_sequence=expected_policy_trust_bundle_sequence,
                )
            )
        if not policy_trust_bundle_report["valid"]:
            errors.extend(
                f"witness set policy trust bundle: {item}"
                for item in policy_trust_bundle_report["errors"][:5]
            )
        if policy_trust_bundle_trust is not None:
            if (
                policy_trust_bundle_trust_root_config is not None
                and policy_trust_bundle_trust_root_keys is not None
            ):
                raise ValueError(
                    "policy trust bundle trust root config cannot be combined with "
                    "root public keys"
                )
            if (
                policy_trust_bundle_trust_root_config is not None
                and policy_trust_bundle_trust_signature is None
            ):
                raise ValueError(
                    "policy trust bundle trust root config requires trust config "
                    "signature"
                )
            if (
                policy_trust_bundle_trust_root_state is not None
                and policy_trust_bundle_trust_root_config is None
            ):
                raise ValueError(
                    "policy trust bundle trust root state requires trust root config"
                )
            if policy_trust_bundle_trust_root_state_anchor is not None and (
                policy_trust_bundle_trust_root_state is None
                or policy_trust_bundle_trust_root_config is None
            ):
                raise ValueError(
                    "policy trust bundle trust root state anchor requires trust root "
                    "state and trust root config"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_signature is not None
                and policy_trust_bundle_trust_root_state_anchor is None
            ):
                raise ValueError(
                    "policy trust bundle trust root state anchor signature requires "
                    "trust root state anchor"
                )
            if policy_trust_bundle_trust_root_state_anchor_state is not None and (
                policy_trust_bundle_trust_root_state_anchor is None
                or policy_trust_bundle_trust_root_state_anchor_signature is None
            ):
                raise ValueError(
                    "policy trust bundle trust root state anchor state requires "
                    "trust root state anchor and signature"
                )
            if (
                require_active_policy_trust_bundle_trust_root
                and policy_trust_bundle_trust_root_keys is None
                and policy_trust_bundle_trust_root_config is None
            ):
                raise ValueError(
                    "require active policy trust bundle trust root requires root "
                    "config or root public keys"
                )
            effective_trust_root_keys = (
                policy_trust_bundle_trust_root_config
                if policy_trust_bundle_trust_root_config is not None
                else policy_trust_bundle_trust_root_keys
            )
            trust_config_signature_report = receiver.verify_witness_set_policy_trust_bundle_trust_config_signature(
                policy_trust_bundle_trust,
                policy_trust_bundle_trust_signature,
                effective_trust_root_keys,
                require_signature=require_signed_policy_trust_bundle_trust_config,
                require_active_root=effective_require_active_root,
            )
            if not trust_config_signature_report["valid"]:
                errors.extend(
                    "witness set policy trust bundle trust config signature: "
                    + item
                    for item in trust_config_signature_report["errors"][:5]
                )
            if policy_trust_bundle_trust_root_state_anchor is not None:
                receiver.validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                    policy_trust_bundle_trust_root_state_anchor
                )
                if policy_trust_bundle_trust_root_state_anchor_signature is None:
                    raise ValueError(
                        "policy trust bundle trust root state anchor signature is required"
                    )
                root_state_anchor_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
                    policy_trust_bundle_trust_root_state_anchor,
                    policy_trust_bundle_trust_root_state_anchor_signature,
                    policy_trust_bundle_trust_root_config,
                    require_active_root=effective_require_active_root,
                )
                if not root_state_anchor_report["valid"]:
                    errors.extend(
                        "witness set policy trust bundle trust root state anchor "
                        "signature: " + item
                        for item in root_state_anchor_report["errors"][:5]
                    )
                if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None:
                    root_state_anchor_pin_policy_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
                        policy_trust_bundle_trust_root_state_anchor_pin_policy,
                        policy_trust_bundle_trust_root_state_anchor_pin_policy_signature,
                        policy_trust_bundle_trust_root_config,
                        require_active_root=effective_require_active_root,
                    )
                    if not root_state_anchor_pin_policy_report["valid"]:
                        errors.extend(
                            "witness set policy trust bundle trust root state anchor "
                            "pin policy signature: " + item
                            for item in root_state_anchor_pin_policy_report["errors"][:5]
                        )
                    if (
                        policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
                        is not None
                    ):
                        root_state_anchor_pin_policy_state_anchor_report = (
                            receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
                                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor,
                                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature,
                                policy_trust_bundle_trust_root_config,
                                require_active_root=effective_require_active_root,
                            )
                        )
                        if not root_state_anchor_pin_policy_state_anchor_report["valid"]:
                            errors.extend(
                                "witness set policy trust bundle trust root state anchor "
                                "pin policy state anchor signature: " + item
                                for item in root_state_anchor_pin_policy_state_anchor_report[
                                    "errors"
                                ][:5]
                            )
                        if (
                            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
                            is not None
                        ):
                            root_state_anchor_pin_policy_state_anchor_transition_report = (
                                receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor,
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state,
                                    require_state=True,
                                )
                            )
                            if not root_state_anchor_pin_policy_state_anchor_transition_report[
                                "valid"
                            ]:
                                errors.extend(
                                    "witness set policy trust bundle trust root state "
                                    "anchor pin policy state anchor state: " + item
                                    for item in root_state_anchor_pin_policy_state_anchor_transition_report[
                                        "errors"
                                    ][:5]
                                )
                    root_state_anchor_pin_policy_transition_report = (
                        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
                            policy_trust_bundle_trust_root_state_anchor_pin_policy,
                            policy_trust_bundle_trust_root_state_anchor_pin_policy_state,
                            require_state=True,
                            anchor=policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor,
                        )
                    )
                    if not root_state_anchor_pin_policy_transition_report["valid"]:
                        errors.extend(
                            "witness set policy trust bundle trust root state anchor "
                            "pin policy state: " + item
                            for item in root_state_anchor_pin_policy_transition_report[
                                "errors"
                            ][:5]
                        )
                if (
                    effective_anchor_min_sequence is not None
                    or effective_anchor_expect_sha256 is not None
                ):
                    root_state_anchor_pin_report = receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
                        policy_trust_bundle_trust_root_state_anchor,
                        min_sequence=effective_anchor_min_sequence,
                        expect_sha256=effective_anchor_expect_sha256,
                    )
                    if not root_state_anchor_pin_report["valid"]:
                        errors.extend(
                            "witness set policy trust bundle trust root state anchor "
                            "pin: " + item
                            for item in root_state_anchor_pin_report["errors"][:5]
                        )
                if policy_trust_bundle_trust_root_state_anchor_state is not None:
                    root_state_anchor_transition_report = (
                        receiver.verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
                            policy_trust_bundle_trust_root_state_anchor,
                            policy_trust_bundle_trust_root_state_anchor_state,
                            require_state=True,
                        )
                    )
                    if not root_state_anchor_transition_report["valid"]:
                        errors.extend(
                            "witness set policy trust bundle trust root state anchor "
                            "state: " + item
                            for item in root_state_anchor_transition_report[
                                "errors"
                            ][:5]
                        )
            root_config_transition_report = None
            if policy_trust_bundle_trust_root_config is not None:
                root_config_transition_report = (
                    receiver.verify_witness_set_policy_trust_bundle_trust_root_config_transition(
                        policy_trust_bundle_trust_root_config,
                        policy_trust_bundle_trust_root_state,
                        anchor=policy_trust_bundle_trust_root_state_anchor,
                    )
                )
                if (
                    policy_trust_bundle_trust_root_config.get("chained")
                    or policy_trust_bundle_trust_root_state is not None
                ) and not root_config_transition_report["valid"]:
                    errors.extend(
                        "witness set policy trust bundle trust root config state: "
                        + item
                        for item in root_config_transition_report["errors"][:5]
                    )
    elif (
        policy_trust_bundle_public_key is not None
        or policy_trust_bundle_public_key_id
        or policy_trust_bundle_trust is not None
        or require_active_policy_trust_bundle_signer
        or expected_policy_trust_bundle_id is not None
        or expected_policy_trust_bundle_sequence is not None
    ):
        raise ValueError(
            "policy trust bundle public key/trust config/expected id/sequence "
            "require policy trust bundle"
        )
    receipt_reports: list[dict[str, Any]] = []
    valid_specs: dict[str, dict[str, Any]] = {}
    missing_witnesses: list[str] = []
    seen_valid_witness_ids: set[str] = set()

    checkpoint_report: dict[str, Any] | None = None
    if checkpoint_doc is not None and receiver_public_key is not None:
        checkpoint_report = receiver.verify_alert_receiver_checkpoint(
            checkpoint_doc, receiver_public_key, receiver_public_key_id
        )
        if not checkpoint_report["valid"]:
            errors.extend(
                f"receiver checkpoint invalid: {item}"
                for item in checkpoint_report["errors"][:5]
            )

    for path in receipt_files:
        doc = _load_json(path, f"witness receipt {path.name}")
        receiver.validate_checkpoint_witness_receipt(doc)
        witness_id = doc["witness_id"]
        spec = specs_by_id.get(witness_id)
        entry: dict[str, Any] = {
            "receipt_file": str(path),
            "witness_id": witness_id,
            "witness_key_id": doc["witness_key_id"],
            "witness_seq": doc["witness_seq"],
            "receipt_sha256": doc["receipt_sha256"],
            "checkpoint_sha256": doc["checkpoint_sha256"],
            "checkpoint_records": doc["checkpoint_records"],
            "checkpoint_head_hash": doc["checkpoint_head_hash"],
            "valid": False,
            "errors": [],
        }
        if spec is None:
            entry["errors"].append(
                f"receipt witness_id {witness_id} is not present in witness set config"
            )
            receipt_reports.append(entry)
            errors.append(entry["errors"][0])
            continue
        if witness_id in seen_valid_witness_ids:
            entry["errors"].append(
                f"duplicate receipt for configured witness_id {witness_id}"
            )
            receipt_reports.append(entry)
            errors.append(entry["errors"][-1])
            continue
        report = receiver.verify_checkpoint_witness_receipt(
            doc,
            spec["public_key"],
            spec["witness_key_id"],
            expected_witness_id=witness_id,
            expected_receiver_key_id=receiver_public_key_id,
        )
        entry["errors"].extend(report["errors"])
        entry["signature_valid"] = report["signature_valid"]
        entry["key_id_matches"] = report["key_id_matches"]
        entry["witness_id_matches"] = report["witness_id_matches"]
        entry["receipt_sha256_matches"] = report["receipt_sha256_matches"]
        entry["receiver_key_id_matches"] = report["receiver_key_id_matches"]
        if checkpoint_report is not None:
            matches_checkpoint = bool(
                checkpoint_report["valid"]
                and checkpoint_report["checkpoint_sha256"]
                == doc["checkpoint_sha256"]
                and checkpoint_report["records"] == doc["checkpoint_records"]
                and checkpoint_report["last_seq"] == doc["checkpoint_last_seq"]
                and checkpoint_report["accepted"] == doc["checkpoint_accepted"]
                and checkpoint_report["duplicates"] == doc["checkpoint_duplicates"]
                and checkpoint_report["head_hash"] == doc["checkpoint_head_hash"]
                and checkpoint_report["updated_at"] == doc["checkpoint_updated_at"]
                and checkpoint_report["receiver_key_id"] == doc["receiver_key_id"]
            )
            entry["checkpoint_matches_receipt"] = matches_checkpoint
            if not matches_checkpoint:
                entry["errors"].append(
                    "receiver checkpoint does not exactly match witness receipt"
                )
        if report["valid"] and not entry["errors"]:
            entry["valid"] = True
            valid_specs[witness_id] = doc
            seen_valid_witness_ids.add(witness_id)
        else:
            errors.append(
                f"witness {witness_id} receipt invalid: "
                + ("; ".join(entry["errors"][:5]) or "verification failed")
            )
        receipt_reports.append(entry)

    snapshot_consistent = True
    snapshot: dict[str, Any] | None = None
    if valid_specs:
        first_doc = next(iter(valid_specs.values()))
        expected_snapshot = _snapshot_tuple(
            first_doc["checkpoint_sha256"], first_doc
        )
        snapshot = {
            "checkpoint_sha256": first_doc["checkpoint_sha256"],
            "checkpoint_records": first_doc["checkpoint_records"],
            "checkpoint_last_seq": first_doc["checkpoint_last_seq"],
            "checkpoint_accepted": first_doc["checkpoint_accepted"],
            "checkpoint_duplicates": first_doc["checkpoint_duplicates"],
            "checkpoint_head_hash": first_doc["checkpoint_head_hash"],
            "checkpoint_updated_at": first_doc["checkpoint_updated_at"],
            "receiver_key_id": first_doc["receiver_key_id"],
        }
        for doc in valid_specs.values():
            if _snapshot_tuple(doc["checkpoint_sha256"], doc) != expected_snapshot:
                snapshot_consistent = False
                errors.append(
                    "valid witness receipts bind inconsistent checkpoint snapshots"
                )
                break
    missing_witnesses = [
        witness_id
        for witness_id in specs_by_id
        if witness_id not in seen_valid_witness_ids
    ]
    valid_witness_count = len(valid_specs)
    quorum_met = valid_witness_count >= quorum
    if not quorum_met:
        errors.append(
            f"witness quorum not met: {valid_witness_count}/{witness_total} "
            f"valid receipts (quorum {quorum})"
        )
    checkpoint_valid: bool | None = None
    checkpoint_matches_receipts: bool | None = None
    if checkpoint_report is not None:
        checkpoint_valid = bool(checkpoint_report["valid"])
        if checkpoint_valid:
            checkpoint_matches_receipts = snapshot is not None and bool(
                snapshot["checkpoint_sha256"]
                == checkpoint_report["checkpoint_sha256"]
                and snapshot["checkpoint_records"] == checkpoint_report["records"]
                and snapshot["checkpoint_last_seq"] == checkpoint_report["last_seq"]
                and snapshot["checkpoint_accepted"] == checkpoint_report["accepted"]
                and snapshot["checkpoint_duplicates"] == checkpoint_report["duplicates"]
                and snapshot["checkpoint_head_hash"] == checkpoint_report["head_hash"]
                and snapshot["checkpoint_updated_at"] == checkpoint_report["updated_at"]
                and snapshot["receiver_key_id"] == checkpoint_report["receiver_key_id"]
            )
            if not checkpoint_matches_receipts:
                errors.append(
                    "receiver checkpoint does not exactly match valid witness receipts"
                )
        else:
            checkpoint_matches_receipts = False
    valid = bool(
        quorum_met
        and snapshot_consistent
        and not any(not item["valid"] for item in receipt_reports)
        and (checkpoint_report is None or (checkpoint_valid and checkpoint_matches_receipts))
        and (policy_report is None or policy_report["valid"])
        and (
            policy_trust_bundle_report is None
            or policy_trust_bundle_report["valid"]
        )
        and (
            trust_config_signature_report is None
            or trust_config_signature_report["valid"]
        )
        and (
            root_state_anchor_report is None
            or root_state_anchor_report["valid"]
        )
        and (
            root_state_anchor_pin_report is None
            or root_state_anchor_pin_report["valid"]
        )
        and (
            root_state_anchor_pin_policy_report is None
            or root_state_anchor_pin_policy_report["valid"]
        )
        and (
            root_state_anchor_pin_policy_state_anchor_report is None
            or root_state_anchor_pin_policy_state_anchor_report["valid"]
        )
        and (
            root_state_anchor_pin_policy_state_anchor_transition_report is None
            or root_state_anchor_pin_policy_state_anchor_transition_report["valid"]
        )
        and (
            root_state_anchor_pin_policy_transition_report is None
            or root_state_anchor_pin_policy_transition_report["valid"]
        )
        and (
            root_state_anchor_transition_report is None
            or root_state_anchor_transition_report["valid"]
        )
        and (
            root_config_transition_report is None
            or not (
                policy_trust_bundle_trust_root_config is not None
                and (
                    policy_trust_bundle_trust_root_config.get("chained")
                    or policy_trust_bundle_trust_root_state is not None
                )
            )
            or root_config_transition_report["valid"]
        )
    )
    return {
        "report_version": 1,
        "report_type": "frame_pilot_monitor_alert_checkpoint_witness_set_verification",
        "valid": valid,
        "quorum": quorum,
        "quorum_met": quorum_met,
        "witness_total": witness_total,
        "receipts_loaded": len(receipt_files),
        "valid_witnesses": valid_witness_count,
        "missing_witnesses": missing_witnesses,
        "snapshot_consistent": snapshot_consistent,
        "checkpoint_snapshot": snapshot,
        "checkpoint_valid": checkpoint_valid,
        "checkpoint_matches_receipts": checkpoint_matches_receipts,
        "checkpoint_file": checkpoint_label,
        "config_sha256": config.get("config_sha256"),
        "policy_configured": policy_report is not None,
        "policy_valid": policy_report["valid"] if policy_report is not None else None,
        "policy_id": policy_report["policy_id"] if policy_report is not None else None,
        "policy_sequence": policy_report["policy_sequence"] if policy_report is not None else None,
        "policy_sha256": policy_report["policy_sha256"] if policy_report is not None else None,
        "policy_signer_key_id": policy_report["signer_key_id"] if policy_report is not None else None,
        "policy_signature_valid": policy_report["signature_valid"] if policy_report is not None else None,
        "policy_signer_key_id_matches": policy_report["signer_key_id_matches"] if policy_report is not None else None,
        "policy_config_sha256_matches": policy_report["config_sha256_matches"] if policy_report is not None else None,
        "policy_trust_configured": policy_trust is not None,
        "policy_trust_config_sha256": (
            policy_report.get("trust_config_sha256") if policy_report is not None else None
        ),
        "policy_signer_status": (
            policy_report.get("signer_status") if policy_report is not None else None
        ),
        "policy_signer_trusted": (
            policy_report.get("signer_trusted") if policy_report is not None else None
        ),
        "policy_signer_active": (
            policy_report.get("signer_active") if policy_report is not None else None
        ),
        "policy_signer_revoked": (
            policy_report.get("signer_revoked") if policy_report is not None else None
        ),
        "require_active_policy_signer": bool(require_active_policy_signer),
        "policy_trust_bundle_configured": policy_trust_bundle_report is not None,
        "policy_trust_bundle_valid": (
            policy_trust_bundle_report["valid"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_id": (
            policy_trust_bundle_report["bundle_id"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_sequence": (
            policy_trust_bundle_report["bundle_sequence"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_sha256": (
            policy_trust_bundle_report["bundle_sha256"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_sha256": (
            policy_trust_bundle_report["trust_config_sha256"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_sha256_matches": (
            policy_trust_bundle_report["trust_config_sha256_matches"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_key_id": (
            policy_trust_bundle_report["signer_key_id"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signature_valid": (
            policy_trust_bundle_report["signature_valid"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_key_id_matches": (
            policy_trust_bundle_report["signer_key_id_matches"]
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_trust_configured": (
            policy_trust_bundle_trust is not None
        ),
        "policy_trust_bundle_trust_mode": (
            policy_trust_bundle_report.get("trust_mode")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_trust_config_sha256": (
            policy_trust_bundle_report.get("signer_trust_config_sha256")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_active_key_id": (
            policy_trust_bundle_report.get("active_key_id")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_status": (
            policy_trust_bundle_report.get("signer_status")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_trusted": (
            policy_trust_bundle_report.get("signer_trusted")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_active": (
            policy_trust_bundle_report.get("signer_active")
            if policy_trust_bundle_report is not None
            else None
        ),
        "policy_trust_bundle_signer_revoked": (
            policy_trust_bundle_report.get("signer_revoked")
            if policy_trust_bundle_report is not None
            else None
        ),
        "require_active_policy_trust_bundle_signer": bool(
            require_active_policy_trust_bundle_signer
        ),
        "expected_policy_trust_bundle_id": expected_policy_trust_bundle_id,
        "expected_policy_trust_bundle_sequence": expected_policy_trust_bundle_sequence,
        "policy_trust_bundle_trust_config_signature_configured": bool(
            (trust_config_signature_report or {}).get("configured", False)
        ),
        "policy_trust_bundle_trust_config_signature_required": bool(
            require_signed_policy_trust_bundle_trust_config
        ),
        "policy_trust_bundle_trust_config_signature_valid": (
            trust_config_signature_report.get("signature_valid")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_signature_trust_config_sha256_matches": (
            trust_config_signature_report.get("trust_config_sha256_matches")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_signature_signer_key_id": (
            trust_config_signature_report.get("signer_key_id")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_signature_trusted": (
            trust_config_signature_report.get("signer_trusted")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_signature_sha256": (
            trust_config_signature_report.get("signature_sha256")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_config_trust_root_key_count": (
            trust_config_signature_report.get("trust_root_key_count")
            if trust_config_signature_report is not None
            else 0
        ),
        "policy_trust_bundle_trust_config_trust_root_key_ids": (
            trust_config_signature_report.get("root_key_ids")
            if trust_config_signature_report is not None
            else []
        ),
        "policy_trust_bundle_trust_root_pinning_mode": (
            trust_config_signature_report.get("root_trust_mode", "none")
            if trust_config_signature_report is not None
            else "none"
        ),
        "policy_trust_bundle_trust_root_config_sha256": (
            trust_config_signature_report.get("root_config_sha256")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_config_chained": (
            root_config_transition_report.get("chained")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_config_sequence": (
            root_config_transition_report.get("config_sequence")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_config_previous_sha256": (
            root_config_transition_report.get("previous_config_sha256")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_checked": (
            root_config_transition_report.get("state_checked")
            if root_config_transition_report is not None
            else False
        ),
        "policy_trust_bundle_trust_root_state_sequence": (
            root_config_transition_report.get("state_sequence")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_sha256": (
            root_config_transition_report.get("state_sha256")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_config_transition": (
            root_config_transition_report.get("transition")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_config_transition_valid": (
            root_config_transition_report.get("valid")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_configured": (
            root_state_anchor_report is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_min_sequence": (
            root_config_transition_report.get("anchor_min_sequence")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_root_config_sha256": (
            root_config_transition_report.get("anchor_root_config_sha256")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_active_key_id": (
            root_config_transition_report.get("anchor_active_key_id")
            if root_config_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_sha256": (
            root_state_anchor_report.get("anchor_sha256")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_signer_key_id": (
            root_state_anchor_report.get("signer_key_id")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_signer_root_status": (
            root_state_anchor_report.get("signer_root_status")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_signer_root_active": (
            root_state_anchor_report.get("signer_root_active")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_signature_valid": (
            root_state_anchor_report.get("signature_valid")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_signature_sha256": (
            root_state_anchor_report.get("signature_sha256")
            if root_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_valid": bool(
            (root_state_anchor_report or {}).get("valid", False)
        ),
        "policy_trust_bundle_trust_root_state_anchor_report": (
            root_state_anchor_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_configured": bool(
            (root_state_anchor_pin_report or {}).get("configured", False)
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_valid": bool(
            (root_state_anchor_pin_report or {}).get("valid", False)
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_min_sequence": (
            (root_state_anchor_pin_report or {}).get("min_sequence")
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_expect_sha256": (
            (root_state_anchor_pin_report or {}).get("expect_sha256")
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_min_sequence_satisfied": (
            (root_state_anchor_pin_report or {}).get("min_sequence_satisfied")
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_sha256_matches": (
            (root_state_anchor_pin_report or {}).get("sha256_matches")
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_report": (
            root_state_anchor_pin_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_configured": (
            root_state_anchor_pin_policy_report is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_valid": bool(
            (root_state_anchor_pin_policy_report or {}).get("valid", False)
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_sequence": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "pin_policy_sequence"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_previous_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "previous_pin_policy_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "pin_policy_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_require_active_root": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "require_active_root"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_anchor_min_sequence": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "anchor_min_sequence"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_anchor_expect_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy.get(
                "anchor_expect_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_signer_key_id": (
            root_state_anchor_pin_policy_report.get("signer_key_id")
            if root_state_anchor_pin_policy_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_signer_root_status": (
            root_state_anchor_pin_policy_report.get("signer_root_status")
            if root_state_anchor_pin_policy_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_signer_root_active": (
            root_state_anchor_pin_policy_report.get("signer_root_active")
            if root_state_anchor_pin_policy_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_valid": (
            root_state_anchor_pin_policy_report.get("signature_valid")
            if root_state_anchor_pin_policy_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_sha256": (
            root_state_anchor_pin_policy_report.get("signature_sha256")
            if root_state_anchor_pin_policy_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_configured": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_checked": bool(
            (root_state_anchor_pin_policy_transition_report or {}).get(
                "state_checked", False
            )
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_sequence": (
            root_state_anchor_pin_policy_transition_report.get("state_sequence")
            if root_state_anchor_pin_policy_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_sha256": (
            root_state_anchor_pin_policy_transition_report.get("state_sha256")
            if root_state_anchor_pin_policy_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_transition": (
            root_state_anchor_pin_policy_transition_report.get("transition")
            if root_state_anchor_pin_policy_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_transition_valid": (
            root_state_anchor_pin_policy_transition_report.get("valid")
            if root_state_anchor_pin_policy_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_report": (
            root_state_anchor_pin_policy_transition_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_report": (
            root_state_anchor_pin_policy_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_configured": (
            root_state_anchor_pin_policy_state_anchor_report is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_valid": bool(
            (root_state_anchor_pin_policy_state_anchor_report or {}).get(
                "valid", False
            )
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.get(
                "min_pin_policy_sequence"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.get(
                "pin_policy_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.get(
                "anchor_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_key_id": (
            root_state_anchor_pin_policy_state_anchor_report.get("signer_key_id")
            if root_state_anchor_pin_policy_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_root_status": (
            root_state_anchor_pin_policy_state_anchor_report.get(
                "signer_root_status"
            )
            if root_state_anchor_pin_policy_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_root_active": bool(
            (root_state_anchor_pin_policy_state_anchor_report or {}).get(
                "signer_root_active", False
            )
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_valid": (
            root_state_anchor_pin_policy_state_anchor_report.get(
                "signature_valid"
            )
            if root_state_anchor_pin_policy_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_sha256": (
            root_state_anchor_pin_policy_state_anchor_report.get(
                "signature_sha256"
            )
            if root_state_anchor_pin_policy_state_anchor_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_below_anchor_floor": (
            root_state_anchor_pin_policy_transition_report.get(
                "state_below_anchor_floor"
            )
            if root_state_anchor_pin_policy_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_report": (
            root_state_anchor_pin_policy_state_anchor_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_chained": bool(
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            and "anchor_sequence"
            in policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_sequence": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.get(
                "anchor_sequence"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_previous_sha256": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.get(
                "previous_anchor_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_configured": (
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
            is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_checked": bool(
            (
                root_state_anchor_pin_policy_state_anchor_transition_report
                or {}
            ).get("state_checked", False)
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_sequence": (
            root_state_anchor_pin_policy_state_anchor_transition_report.get(
                "state_sequence"
            )
            if root_state_anchor_pin_policy_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_min_sequence": (
            root_state_anchor_pin_policy_state_anchor_transition_report.get(
                "state_min_pin_policy_sequence"
            )
            if root_state_anchor_pin_policy_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_sha256": (
            root_state_anchor_pin_policy_state_anchor_transition_report.get(
                "state_sha256"
            )
            if root_state_anchor_pin_policy_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_transition": (
            root_state_anchor_pin_policy_state_anchor_transition_report.get(
                "transition"
            )
            if root_state_anchor_pin_policy_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_transition_valid": (
            root_state_anchor_pin_policy_state_anchor_transition_report.get("valid")
            if root_state_anchor_pin_policy_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_report": (
            root_state_anchor_pin_policy_state_anchor_transition_report
        ),
        "policy_trust_bundle_trust_root_state_anchor_chained": bool(
            policy_trust_bundle_trust_root_state_anchor is not None
            and "anchor_sequence"
            in policy_trust_bundle_trust_root_state_anchor
        ),
        "policy_trust_bundle_trust_root_state_anchor_sequence": (
            policy_trust_bundle_trust_root_state_anchor.get("anchor_sequence")
            if policy_trust_bundle_trust_root_state_anchor is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_previous_sha256": (
            policy_trust_bundle_trust_root_state_anchor.get(
                "previous_anchor_sha256"
            )
            if policy_trust_bundle_trust_root_state_anchor is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_configured": (
            policy_trust_bundle_trust_root_state_anchor_state is not None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_checked": bool(
            (root_state_anchor_transition_report or {}).get(
                "state_checked", False
            )
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_sequence": (
            root_state_anchor_transition_report.get("state_sequence")
            if root_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_min_sequence": (
            root_state_anchor_transition_report.get("state_min_root_config_sequence")
            if root_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_sha256": (
            root_state_anchor_transition_report.get("state_sha256")
            if root_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_transition": (
            root_state_anchor_transition_report.get("transition")
            if root_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_transition_valid": (
            root_state_anchor_transition_report.get("valid")
            if root_state_anchor_transition_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_state_anchor_state_report": (
            root_state_anchor_transition_report
        ),
        "policy_trust_bundle_trust_root_config_state_report": (
            root_config_transition_report
        ),
        "policy_trust_bundle_active_trust_root_key_id": (
            trust_config_signature_report.get("active_root_key_id")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_status": (
            trust_config_signature_report.get("signer_root_status")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_signer_active": (
            trust_config_signature_report.get("signer_root_active")
            if trust_config_signature_report is not None
            else None
        ),
        "policy_trust_bundle_trust_root_signer_revoked": (
            trust_config_signature_report.get("signer_root_revoked")
            if trust_config_signature_report is not None
            else None
        ),
        "require_active_policy_trust_bundle_trust_root": bool(
            require_active_policy_trust_bundle_trust_root
        ),
        "policy_trust_bundle_trust_root_active_key_count": (
            trust_config_signature_report.get("root_active_key_count")
            if trust_config_signature_report is not None
            else 0
        ),
        "policy_trust_bundle_trust_root_previous_key_count": (
            trust_config_signature_report.get("root_previous_key_count")
            if trust_config_signature_report is not None
            else 0
        ),
        "policy_trust_bundle_trust_root_revoked_key_count": (
            trust_config_signature_report.get("root_revoked_key_count")
            if trust_config_signature_report is not None
            else 0
        ),
        "policy_trust_bundle_trust_config_signature_report": trust_config_signature_report,
        "policy_trust_bundle": policy_trust_bundle_report,
        "policy": policy_report,
        "receipts": receipt_reports,
        "errors": errors,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 FramePilot 多见证检查点回执集合与法定人数"
    )
    parser.add_argument(
        "--config",
        required=True,
        help="多见证集合 JSON 配置路径（与 --witness-set-config 相同格式）",
    )
    parser.add_argument(
        "--receipts-dir",
        required=True,
        help="见证回执 JSON 目录（monitor_alert_receiver.py --witness-receipt-dir 输出）",
    )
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
    parser.add_argument(
        "--policy",
        default="",
        help="可选：多见证集合 Ed25519 策略信封 JSON 路径（需同时提供 --policy-public-key）",
    )
    parser.add_argument(
        "--policy-public-key",
        default="",
        help="可选：钉扎的多见证策略 Ed25519 公钥 PEM 路径（与 --policy-trust-config 互斥）",
    )
    parser.add_argument(
        "--policy-trust-config",
        default="",
        help="可选：多见证策略签名密钥信任集 JSON（active/previous_public_only/revoked）",
    )
    parser.add_argument(
        "--require-active-policy-signer",
        action="store_true",
        help="可选：要求策略签名者状态必须为 active（需配合 --policy-trust-config）",
    )
    parser.add_argument(
        "--policy-trust-bundle",
        default="",
        help="可选：策略签名密钥信任集离线签名信封 JSON（需配合 --policy-trust-config 与 --policy-trust-bundle-public-key 或 --policy-trust-bundle-trust-config）",
    )
    parser.add_argument(
        "--policy-trust-bundle-public-key",
        default="",
        help="可选：钉扎的信任集信封 Ed25519 公钥 PEM 路径（与 --policy-trust-bundle-trust-config 互斥）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-config",
        default="",
        help="可选：信任集信封签名密钥信任根 JSON（active/previous_public_only/revoked）",
    )
    parser.add_argument(
        "--require-active-policy-trust-bundle-signer",
        action="store_true",
        help="可选：要求信任集信封签名者状态必须为 active（需配合 --policy-trust-bundle-trust-config）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-config-signature",
        default="",
        help="可选：信任根文件 Ed25519 离线签名 JSON（需配合 --policy-trust-bundle-trust-config 与 --policy-trust-bundle-trust-root-public-key）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-public-key",
        action="append",
        default=[],
        metavar="PATH",
        help="可重复：钉扎的信任根 Ed25519 公钥 PEM 路径（支持多根公钥轮换；需配合 --policy-trust-bundle-trust-config-signature）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-config",
        default="",
        help="可选：信任根签名钉扎根公钥策略配置 JSON（active/previous_public_only/revoked）；与 --policy-trust-bundle-trust-root-public-key 互斥，需配合 --policy-trust-bundle-trust-config-signature",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state",
        default="",
        help="可选：根公钥策略配置序列防回滚状态 JSON（只读校验，不修改状态文件；需配合 --policy-trust-bundle-trust-root-config）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor",
        default="",
        help="可选：根公钥策略配置防回滚外部最低序号锚 JSON（只读校验；需配合 --policy-trust-bundle-trust-root-state 与 --policy-trust-bundle-trust-root-config）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-signature",
        default="",
        help="可选：根公钥策略配置防回滚外部锚离线签名 JSON（需配合 --policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-state",
        default="",
        help="可选：外部锚序列链持久化防回滚状态 JSON（只读校验；需配合 --policy-trust-bundle-trust-root-state-anchor 与 --policy-trust-bundle-trust-root-state-anchor-signature）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-min-sequence",
        default="",
        help="可选：部署级外部锚最低序号钉扎（要求链式锚且 anchor_sequence 不低于该正整数；需配合 --policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-expect-sha256",
        default="",
        help="可选：部署级外部锚摘要精确钉扎（64 位小写十六进制；需配合 --policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy",
        default="",
        help="可选：部署级锚钉扎策略 JSON（只读校验；需配合策略签名、策略状态与锚状态）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
        default="",
        help="可选：部署级锚钉扎策略离线签名 JSON（需配合 --policy-trust-bundle-trust-root-state-anchor-pin-policy）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
        default="",
        help="可选：部署级锚钉扎策略序列防回滚状态 JSON（只读校验；需配合 --policy-trust-bundle-trust-root-state-anchor-pin-policy）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
        default="",
        help="可选：锚钉扎策略状态外部签名锚 JSON（只读校验；需配合策略、策略状态与锚签名）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
        default="",
        help="可选：锚钉扎策略状态外部锚离线签名 JSON（需配合 --policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor）",
    )
    parser.add_argument(
        "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state",
        default="",
        help="可选：策略状态外部锚持久化锚状态 JSON（只读校验；配合链式策略状态锚拒绝整体回放到旧合法锚）",
    )
    parser.add_argument(
        "--require-signed-policy-trust-bundle-trust-config",
        action="store_true",
        help="可选：要求信任根文件必须提供经钉扎根公钥验证的离线签名（需配合 --policy-trust-bundle-trust-config）",
    )
    parser.add_argument(
        "--require-active-policy-trust-bundle-trust-root",
        action="store_true",
        help="可选：要求信任根文件签名者是根公钥策略配置中的 active 根钥，拒绝 previous_public_only 与 revoked",
    )
    parser.add_argument(
        "--expect-policy-trust-bundle-id",
        default="",
        help="可选：要求信任集信封 bundle_id 精确匹配该值（需配合 --policy-trust-bundle）",
    )
    parser.add_argument(
        "--expect-policy-trust-bundle-sequence",
        default="",
        help="可选：要求信任集信封 bundle_sequence 精确匹配该正整数（需配合 --policy-trust-bundle）",
    )
    parser.add_argument(
        "--expect-policy-id",
        default="",
        help="可选：要求策略 policy_id 精确匹配该值",
    )
    parser.add_argument(
        "--expect-policy-sequence",
        default="",
        help="可选：要求策略 policy_sequence 精确匹配该正整数",
    )
    parser.add_argument("--out", default="", help="可选：核验报告 JSON 输出路径")
    args = parser.parse_args(argv)

    config_path = Path(args.config.strip()).expanduser()
    receipts_dir = Path(args.receipts_dir.strip()).expanduser()
    receiver_public_key: Any | None = None
    receiver_public_key_id: str | None = None
    checkpoint_doc: dict[str, Any] | None = None
    policy_doc: dict[str, Any] | None = None
    policy_public_key: Any | None = None
    policy_public_key_id: str | None = None
    policy_trust: dict[str, Any] | None = None
    expected_policy_sequence: int | None = None
    policy_trust_bundle: dict[str, Any] | None = None
    policy_trust_bundle_public_key: Any | None = None
    policy_trust_bundle_public_key_id: str | None = None
    policy_trust_bundle_trust: dict[str, Any] | None = None
    policy_trust_bundle_trust_signature: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_keys: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_config: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_signature: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_state: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy_signature: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature: dict[str, Any] | None = None
    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state: dict[str, Any] | None = None
    expected_anchor_min_sequence: int | None = None
    expected_anchor_expect_sha256: str | None = None
    require_signed_trust_config = bool(
        args.require_signed_policy_trust_bundle_trust_config
    )
    require_active_trust_root = bool(
        args.require_active_policy_trust_bundle_trust_root
    )
    expected_policy_trust_bundle_sequence: int | None = None
    try:
        config = receiver.load_checkpoint_witness_set_config(
            config_path, default_token="", require_tokens=False
        )
        if not receipts_dir.is_dir():
            raise ValueError("receipts dir does not exist or is not a directory")
        # 预检全部回执文件可读且结构合法，结构类问题统一按退出码 2 处理。
        for path in sorted(
            item
            for item in receipts_dir.iterdir()
            if item.is_file() and item.suffix.lower() == ".json"
        ):
            doc = _load_json(path, f"witness receipt {path.name}")
            receiver.validate_checkpoint_witness_receipt(doc)
        if args.receiver_public_key.strip():
            receiver_public_key, receiver_public_key_id = anchor.load_log_public_key(
                args.receiver_public_key.strip()
            )
        elif args.checkpoint.strip():
            raise ValueError("--checkpoint requires --receiver-public-key")
        if args.checkpoint.strip():
            checkpoint_path = Path(args.checkpoint.strip()).expanduser()
            checkpoint_doc = _load_json(
                checkpoint_path, "monitor alert receiver checkpoint"
            )
            receiver.validate_alert_receiver_checkpoint(checkpoint_doc)
        policy_path_text = args.policy.strip()
        policy_public_key_path = args.policy_public_key.strip()
        policy_trust_path = args.policy_trust_config.strip()
        require_active = bool(args.require_active_policy_signer)
        trust_bundle_path_text = args.policy_trust_bundle.strip()
        trust_bundle_public_key_path = args.policy_trust_bundle_public_key.strip()
        trust_bundle_trust_path = args.policy_trust_bundle_trust_config.strip()
        trust_bundle_trust_signature_path = (
            args.policy_trust_bundle_trust_config_signature.strip()
        )
        trust_bundle_trust_root_public_key_paths = [
            item.strip()
            for item in args.policy_trust_bundle_trust_root_public_key
        ]
        trust_bundle_trust_root_config_path = (
            args.policy_trust_bundle_trust_root_config.strip()
        )
        trust_bundle_trust_root_state_path = (
            args.policy_trust_bundle_trust_root_state.strip()
        )
        trust_bundle_trust_root_state_anchor_path = (
            args.policy_trust_bundle_trust_root_state_anchor.strip()
        )
        trust_bundle_trust_root_state_anchor_signature_path = (
            args.policy_trust_bundle_trust_root_state_anchor_signature.strip()
        )
        trust_bundle_trust_root_state_anchor_state_path = (
            args.policy_trust_bundle_trust_root_state_anchor_state.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_signature_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy_signature.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_state_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy_state.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature.strip()
        )
        trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path = (
            args.policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state.strip()
        )
        trust_bundle_trust_root_state_anchor_min_sequence_text = (
            args.policy_trust_bundle_trust_root_state_anchor_min_sequence.strip()
        )
        trust_bundle_trust_root_state_anchor_expect_sha256_text = (
            args.policy_trust_bundle_trust_root_state_anchor_expect_sha256.strip()
        )
        if any(not item for item in trust_bundle_trust_root_public_key_paths):
            raise ValueError(
                "--policy-trust-bundle-trust-root-public-key must not be empty"
            )
        if (
            trust_bundle_trust_root_config_path
            and trust_bundle_trust_root_public_key_paths
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-config cannot be combined "
                "with --policy-trust-bundle-trust-root-public-key"
            )
        if trust_bundle_trust_signature_path and not trust_bundle_trust_path:
            raise ValueError(
                "--policy-trust-bundle-trust-config-signature requires "
                "--policy-trust-bundle-trust-config"
            )
        if trust_bundle_trust_root_public_key_paths and not trust_bundle_trust_path:
            raise ValueError(
                "--policy-trust-bundle-trust-root-public-key requires "
                "--policy-trust-bundle-trust-config"
            )
        if (
            trust_bundle_trust_root_config_path
            and not trust_bundle_trust_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-config requires "
                "--policy-trust-bundle-trust-config"
            )
        if (
            trust_bundle_trust_root_state_path
            and not trust_bundle_trust_root_config_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state requires "
                "--policy-trust-bundle-trust-root-config"
            )
        if trust_bundle_trust_root_state_anchor_path and (
            not trust_bundle_trust_root_state_path
            or not trust_bundle_trust_root_config_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor requires "
                "--policy-trust-bundle-trust-root-state and "
                "--policy-trust-bundle-trust-root-config"
            )
        if (
            trust_bundle_trust_root_state_anchor_signature_path
            and not trust_bundle_trust_root_state_anchor_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-signature requires "
                "--policy-trust-bundle-trust-root-state-anchor"
            )
        if (
            trust_bundle_trust_root_state_anchor_path
            and not trust_bundle_trust_root_state_anchor_signature_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor requires "
                "--policy-trust-bundle-trust-root-state-anchor-signature"
            )
        if trust_bundle_trust_root_state_anchor_state_path and not (
            trust_bundle_trust_root_state_anchor_path
            and trust_bundle_trust_root_state_anchor_signature_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-state requires "
                "--policy-trust-bundle-trust-root-state-anchor and "
                "--policy-trust-bundle-trust-root-state-anchor-signature"
            )
        if (
            trust_bundle_trust_root_state_anchor_pin_policy_signature_path
            and not trust_bundle_trust_root_state_anchor_pin_policy_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature "
                "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy"
            )
        if (
            trust_bundle_trust_root_state_anchor_pin_policy_state_path
            and not trust_bundle_trust_root_state_anchor_pin_policy_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state "
                "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy"
            )
        if trust_bundle_trust_root_state_anchor_pin_policy_path:
            if not trust_bundle_trust_root_state_anchor_pin_policy_signature_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-signature"
                )
            if not trust_bundle_trust_root_state_anchor_pin_policy_state_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-state"
                )
            if not trust_bundle_trust_root_state_anchor_state_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy "
                    "requires --policy-trust-bundle-trust-root-state-anchor-state"
                )
        if (
            trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
            and not trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state "
                "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor"
            )
        if (
            trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
            and not trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature "
                "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor"
            )
        if trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path:
            if not trust_bundle_trust_root_state_anchor_pin_policy_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy"
                )
            if not trust_bundle_trust_root_state_anchor_pin_policy_signature_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-signature"
                )
            if not trust_bundle_trust_root_state_anchor_pin_policy_state_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-state"
                )
            if not trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                    "requires --policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature"
                )
        if (
            trust_bundle_trust_root_state_anchor_min_sequence_text
            and not trust_bundle_trust_root_state_anchor_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence "
                "requires --policy-trust-bundle-trust-root-state-anchor"
            )
        if (
            trust_bundle_trust_root_state_anchor_expect_sha256_text
            and not trust_bundle_trust_root_state_anchor_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-root-state-anchor-expect-sha256 "
                "requires --policy-trust-bundle-trust-root-state-anchor"
            )
        if trust_bundle_trust_root_state_anchor_min_sequence_text:
            try:
                expected_anchor_min_sequence = int(
                    trust_bundle_trust_root_state_anchor_min_sequence_text
                )
            except ValueError as exc:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-min-sequence "
                    "must be a positive integer"
                ) from exc
            if expected_anchor_min_sequence < 1:
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-min-sequence "
                    "must be a positive integer"
                )
        if trust_bundle_trust_root_state_anchor_expect_sha256_text:
            if (
                len(trust_bundle_trust_root_state_anchor_expect_sha256_text) != 64
                or any(
                    ch not in "0123456789abcdef"
                    for ch in trust_bundle_trust_root_state_anchor_expect_sha256_text
                )
            ):
                raise ValueError(
                    "--policy-trust-bundle-trust-root-state-anchor-expect-sha256 "
                    "must be 64 lowercase hex characters"
                )
            expected_anchor_expect_sha256 = (
                trust_bundle_trust_root_state_anchor_expect_sha256_text
            )
        if require_signed_trust_config and not trust_bundle_trust_path:
            raise ValueError(
                "--require-signed-policy-trust-bundle-trust-config requires "
                "--policy-trust-bundle-trust-config"
            )
        if require_active_trust_root and not trust_bundle_trust_path:
            raise ValueError(
                "--require-active-policy-trust-bundle-trust-root requires "
                "--policy-trust-bundle-trust-config"
            )
        if trust_bundle_trust_signature_path and not (
            trust_bundle_trust_root_public_key_paths
            or trust_bundle_trust_root_config_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-config-signature requires "
                "--policy-trust-bundle-trust-root-public-key or "
                "--policy-trust-bundle-trust-root-config"
            )
        if trust_bundle_trust_root_public_key_paths and not trust_bundle_trust_signature_path:
            raise ValueError(
                "--policy-trust-bundle-trust-root-public-key requires "
                "--policy-trust-bundle-trust-config-signature"
            )
        if trust_bundle_trust_root_config_path and not trust_bundle_trust_signature_path:
            raise ValueError(
                "--policy-trust-bundle-trust-root-config requires "
                "--policy-trust-bundle-trust-config-signature"
            )
        if require_active_trust_root and not (
            trust_bundle_trust_root_public_key_paths
            or trust_bundle_trust_root_config_path
        ):
            raise ValueError(
                "--require-active-policy-trust-bundle-trust-root requires "
                "--policy-trust-bundle-trust-root-public-key or "
                "--policy-trust-bundle-trust-root-config"
            )
        if require_signed_trust_config and not trust_bundle_trust_signature_path:
            raise ValueError(
                "--require-signed-policy-trust-bundle-trust-config requires "
                "--policy-trust-bundle-trust-config-signature"
            )
        if (
            trust_bundle_trust_signature_path
            or trust_bundle_trust_root_public_key_paths
            or trust_bundle_trust_root_config_path
            or trust_bundle_trust_root_state_path
            or trust_bundle_trust_root_state_anchor_path
            or trust_bundle_trust_root_state_anchor_signature_path
            or trust_bundle_trust_root_state_anchor_state_path
            or trust_bundle_trust_root_state_anchor_pin_policy_path
            or trust_bundle_trust_root_state_anchor_pin_policy_signature_path
            or trust_bundle_trust_root_state_anchor_pin_policy_state_path
            or trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
            or trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
            or trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
            or trust_bundle_trust_root_state_anchor_min_sequence_text
            or trust_bundle_trust_root_state_anchor_expect_sha256_text
            or require_signed_trust_config
            or require_active_trust_root
        ) and not trust_bundle_path_text:
            raise ValueError(
                "--policy-trust-bundle-trust-config-signature/"
                "--policy-trust-bundle-trust-root-public-key/"
                "--policy-trust-bundle-trust-root-config/"
                "--policy-trust-bundle-trust-root-state/"
                "--policy-trust-bundle-trust-root-state-anchor/"
                "--policy-trust-bundle-trust-root-state-anchor-signature/"
                "--policy-trust-bundle-trust-root-state-anchor-state/"
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy/"
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-signature/"
                "--policy-trust-bundle-trust-root-state-anchor-pin-policy-state/"
                "--policy-trust-bundle-trust-root-state-anchor-min-sequence/"
                "--policy-trust-bundle-trust-root-state-anchor-expect-sha256/"
                "--require-signed-policy-trust-bundle-trust-config/"
                "--require-active-policy-trust-bundle-trust-root require "
                "--policy-trust-bundle"
            )
        require_active_bundle_signer = bool(
            args.require_active_policy_trust_bundle_signer
        )
        expect_bundle_id_text = args.expect_policy_trust_bundle_id.strip()
        expect_bundle_sequence_text = (
            args.expect_policy_trust_bundle_sequence.strip()
        )
        if trust_bundle_public_key_path and not trust_bundle_path_text:
            raise ValueError(
                "--policy-trust-bundle-public-key requires --policy-trust-bundle"
            )
        if trust_bundle_trust_path and not trust_bundle_path_text:
            raise ValueError(
                "--policy-trust-bundle-trust-config requires --policy-trust-bundle"
            )
        if (
            trust_bundle_public_key_path
            and trust_bundle_trust_path
        ):
            raise ValueError(
                "--policy-trust-bundle-trust-config cannot be combined with "
                "--policy-trust-bundle-public-key"
            )
        if require_active_bundle_signer and not trust_bundle_trust_path:
            raise ValueError(
                "--require-active-policy-trust-bundle-signer requires "
                "--policy-trust-bundle-trust-config"
            )
        if (expect_bundle_id_text or expect_bundle_sequence_text) and not trust_bundle_path_text:
            raise ValueError(
                "--expect-policy-trust-bundle-id/--expect-policy-trust-bundle-sequence "
                "require --policy-trust-bundle"
            )
        if trust_bundle_path_text:
            if not policy_trust_path:
                raise ValueError(
                    "--policy-trust-bundle requires --policy-trust-config"
                )
            if not (
                trust_bundle_public_key_path or trust_bundle_trust_path
            ):
                raise ValueError(
                    "--policy-trust-bundle requires "
                    "--policy-trust-bundle-public-key or "
                    "--policy-trust-bundle-trust-config"
                )
        if policy_trust_path and policy_public_key_path:
            raise ValueError(
                "--policy-trust-config cannot be combined with --policy-public-key"
            )
        if require_active and not policy_trust_path:
            raise ValueError(
                "--require-active-policy-signer requires --policy-trust-config"
            )
        if policy_path_text or policy_public_key_path or policy_trust_path:
            if not policy_path_text:
                raise ValueError(
                    "--policy-public-key/--policy-trust-config require --policy"
                )
            if policy_trust_path:
                policy_doc = receiver.load_witness_set_policy_file(policy_path_text)
                policy_trust = receiver.load_witness_set_policy_trust_config(
                    policy_trust_path
                )
                if trust_bundle_path_text:
                    policy_trust_bundle = (
                        receiver.load_witness_set_policy_trust_bundle_file(
                            trust_bundle_path_text
                        )
                    )
                    if trust_bundle_public_key_path:
                        (
                            policy_trust_bundle_public_key,
                            policy_trust_bundle_public_key_id,
                        ) = anchor.load_log_public_key(trust_bundle_public_key_path)
                    else:
                        policy_trust_bundle_trust = (
                            receiver.load_witness_set_policy_trust_bundle_trust_config(
                                trust_bundle_trust_path
                            )
                        )
                        if trust_bundle_trust_signature_path:
                            policy_trust_bundle_trust_signature = (
                                receiver.load_witness_set_policy_trust_bundle_trust_config_signature(
                                    trust_bundle_trust_signature_path
                                )
                            )
                        if trust_bundle_trust_root_config_path:
                            policy_trust_bundle_trust_root_config = (
                                receiver.load_witness_set_policy_trust_bundle_trust_root_config(
                                    trust_bundle_trust_root_config_path
                                )
                            )
                            if trust_bundle_trust_root_state_path:
                                policy_trust_bundle_trust_root_state = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state(
                                        trust_bundle_trust_root_state_path
                                    )
                                )
                            if trust_bundle_trust_root_state_anchor_path:
                                policy_trust_bundle_trust_root_state_anchor = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                                        trust_bundle_trust_root_state_anchor_path
                                    )
                                )
                            if trust_bundle_trust_root_state_anchor_signature_path:
                                policy_trust_bundle_trust_root_state_anchor_signature = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
                                        trust_bundle_trust_root_state_anchor_signature_path
                                    )
                                )
                            if trust_bundle_trust_root_state_anchor_state_path:
                                policy_trust_bundle_trust_root_state_anchor_state = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                                        trust_bundle_trust_root_state_anchor_state_path
                                    )
                                )
                            if trust_bundle_trust_root_state_anchor_pin_policy_path:
                                policy_trust_bundle_trust_root_state_anchor_pin_policy = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                                        trust_bundle_trust_root_state_anchor_pin_policy_path
                                    )
                                )
                                policy_trust_bundle_trust_root_state_anchor_pin_policy_signature = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
                                        trust_bundle_trust_root_state_anchor_pin_policy_signature_path
                                    )
                                )
                                policy_trust_bundle_trust_root_state_anchor_pin_policy_state = (
                                    receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                                        trust_bundle_trust_root_state_anchor_pin_policy_state_path
                                    )
                                )
                                if trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path:
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor = (
                                        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
                                            trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
                                        )
                                    )
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature = (
                                        receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
                                            trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
                                        )
                                    )
                                    if trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path:
                                        policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state = (
                                            receiver.load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
                                                trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
                                            )
                                        )
                        elif trust_bundle_trust_root_public_key_paths:
                            policy_trust_bundle_trust_root_keys = (
                                receiver.load_witness_set_policy_trust_bundle_trust_root_public_keys(
                                    trust_bundle_trust_root_public_key_paths
                                )
                            )
            elif policy_public_key_path:
                policy_doc = receiver.load_witness_set_policy_file(policy_path_text)
                policy_public_key, policy_public_key_id = anchor.load_log_public_key(
                    policy_public_key_path
                )
            else:
                raise ValueError(
                    "--policy requires --policy-public-key or --policy-trust-config"
                )
        elif (
            args.expect_policy_id.strip()
            or args.expect_policy_sequence.strip()
        ):
            raise ValueError(
                "--expect-policy-id/--expect-policy-sequence require --policy"
            )
        if args.expect_policy_sequence.strip():
            try:
                expected_policy_sequence = int(args.expect_policy_sequence.strip())
            except ValueError as exc:
                raise ValueError(
                    "--expect-policy-sequence must be a positive integer"
                ) from exc
            if expected_policy_sequence < 1:
                raise ValueError(
                    "--expect-policy-sequence must be a positive integer"
                )
        if expect_bundle_sequence_text:
            try:
                expected_policy_trust_bundle_sequence = int(
                    expect_bundle_sequence_text
                )
            except ValueError as exc:
                raise ValueError(
                    "--expect-policy-trust-bundle-sequence must be a positive integer"
                ) from exc
            if expected_policy_trust_bundle_sequence < 1:
                raise ValueError(
                    "--expect-policy-trust-bundle-sequence must be a positive integer"
                )
    except (ValueError, OSError) as exc:
        print(f"invalid checkpoint witness set input: {exc}", file=sys.stderr)
        return 2

    try:
        report = verify_witness_receipt_set(
            config,
            receipts_dir,
            receiver_public_key=receiver_public_key,
            receiver_public_key_id=receiver_public_key_id,
            checkpoint_doc=checkpoint_doc,
            checkpoint_label=(
                str(Path(args.checkpoint.strip()).expanduser())
                if args.checkpoint.strip()
                else None
            ),
            policy_doc=policy_doc,
            policy_public_key=policy_public_key,
            policy_public_key_id=policy_public_key_id,
            policy_trust=policy_trust,
            require_active_policy_signer=require_active,
            expected_policy_id=args.expect_policy_id.strip() or None,
            expected_policy_sequence=expected_policy_sequence,
            policy_trust_bundle=policy_trust_bundle,
            policy_trust_bundle_public_key=policy_trust_bundle_public_key,
            policy_trust_bundle_public_key_id=policy_trust_bundle_public_key_id,
            policy_trust_bundle_trust=policy_trust_bundle_trust,
            require_active_policy_trust_bundle_signer=require_active_bundle_signer,
            policy_trust_bundle_trust_signature=policy_trust_bundle_trust_signature,
            policy_trust_bundle_trust_root_keys=policy_trust_bundle_trust_root_keys,
            policy_trust_bundle_trust_root_config=policy_trust_bundle_trust_root_config,
            policy_trust_bundle_trust_root_state=policy_trust_bundle_trust_root_state,
            policy_trust_bundle_trust_root_state_anchor=policy_trust_bundle_trust_root_state_anchor,
            policy_trust_bundle_trust_root_state_anchor_signature=policy_trust_bundle_trust_root_state_anchor_signature,
            policy_trust_bundle_trust_root_state_anchor_state=policy_trust_bundle_trust_root_state_anchor_state,
            policy_trust_bundle_trust_root_state_anchor_min_sequence=expected_anchor_min_sequence,
            policy_trust_bundle_trust_root_state_anchor_expect_sha256=expected_anchor_expect_sha256,
            policy_trust_bundle_trust_root_state_anchor_pin_policy=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy
            ),
            policy_trust_bundle_trust_root_state_anchor_pin_policy_signature=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy_signature
            ),
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state
            ),
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            ),
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
            ),
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state=(
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
            ),
            require_signed_policy_trust_bundle_trust_config=require_signed_trust_config,
            require_active_policy_trust_bundle_trust_root=require_active_trust_root,
            expected_policy_trust_bundle_id=expect_bundle_id_text or None,
            expected_policy_trust_bundle_sequence=expected_policy_trust_bundle_sequence,
        )
    except (ValueError, OSError) as exc:
        print(f"invalid checkpoint witness set input: {exc}", file=sys.stderr)
        return 2

    report["config_file"] = str(config_path)
    report["receipts_dir"] = str(receipts_dir)
    report["receiver_public_key_id"] = receiver_public_key_id
    report["policy_file"] = str(Path(args.policy.strip()).expanduser()) if args.policy.strip() else None
    report["policy_public_key_id"] = policy_public_key_id
    report["policy_trust_config_file"] = (
        str(Path(args.policy_trust_config.strip()).expanduser())
        if args.policy_trust_config.strip()
        else None
    )
    report["policy_trust_bundle_file"] = (
        str(Path(args.policy_trust_bundle.strip()).expanduser())
        if args.policy_trust_bundle.strip()
        else None
    )
    report["policy_trust_bundle_public_key_id"] = (
        policy_trust_bundle_public_key_id
    )
    report["policy_trust_bundle_trust_config_file"] = (
        str(Path(args.policy_trust_bundle_trust_config.strip()).expanduser())
        if args.policy_trust_bundle_trust_config.strip()
        else None
    )
    report["policy_trust_bundle_trust_config_signature_file"] = (
        str(
            Path(
                args.policy_trust_bundle_trust_config_signature.strip()
            ).expanduser()
        )
        if args.policy_trust_bundle_trust_config_signature.strip()
        else None
    )
    report["policy_trust_bundle_trust_root_config_file"] = (
        str(Path(trust_bundle_trust_root_config_path).expanduser())
        if trust_bundle_trust_root_config_path
        else None
    )
    report["policy_trust_bundle_trust_root_config_state_file"] = (
        str(Path(trust_bundle_trust_root_state_path).expanduser())
        if trust_bundle_trust_root_state_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_file"] = (
        str(Path(trust_bundle_trust_root_state_anchor_path).expanduser())
        if trust_bundle_trust_root_state_anchor_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_signature_file"] = (
        str(
            Path(
                trust_bundle_trust_root_state_anchor_signature_path
            ).expanduser()
        )
        if trust_bundle_trust_root_state_anchor_signature_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_state_file"] = (
        str(Path(trust_bundle_trust_root_state_anchor_state_path).expanduser())
        if trust_bundle_trust_root_state_anchor_state_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_pin_policy_file"] = (
        str(Path(trust_bundle_trust_root_state_anchor_pin_policy_path).expanduser())
        if trust_bundle_trust_root_state_anchor_pin_policy_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_file"] = (
        str(
            Path(
                trust_bundle_trust_root_state_anchor_pin_policy_signature_path
            ).expanduser()
        )
        if trust_bundle_trust_root_state_anchor_pin_policy_signature_path
        else None
    )
    report["policy_trust_bundle_trust_root_state_anchor_pin_policy_state_file"] = (
        str(
            Path(
                trust_bundle_trust_root_state_anchor_pin_policy_state_path
            ).expanduser()
        )
        if trust_bundle_trust_root_state_anchor_pin_policy_state_path
        else None
    )
    effective_root_keys_doc = (
        policy_trust_bundle_trust_root_config
        if policy_trust_bundle_trust_root_config is not None
        else policy_trust_bundle_trust_root_keys
    )
    report["policy_trust_bundle_trust_root_public_key_ids"] = (
        effective_root_keys_doc["key_ids"]
        if effective_root_keys_doc is not None
        else []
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