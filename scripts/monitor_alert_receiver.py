#!/usr/bin/env python3
"""FramePilot 透明日志监控告警接收服务（v0.5.62）。

职责：
- 接收 `transparency_log_monitor.py --alert-webhook` 投递的 Ed25519 签名告警信封；
- 使用钉扎的告警签名公钥验签并绑定请求头、信封与告警摘要；
- 按 alert_sha256 幂等去重：首次落账返回 201，重复返回 200；
- 生成由接收方 Ed25519 密钥签名的接收回执，并写入带哈希链的只追加账本；
- 每次落账后签发接收方 Ed25519 账本检查点，启动与请求期校验账本未被截断或替换；
- v0.5.48：可选接入独立检查点见证服务，将每次检查点外送签名见证并核对单调锚点，
  发现接收账本与检查点被成对回滚或分叉时失败关闭；
- v0.5.49：支持 `--witness-set-config` 多见证法定人数（strict majority quorum），
  任一见证报告回滚/分叉即失败关闭，不足法定人数失败关闭，允许配额内单见证故障；
- v0.5.50：支持对多见证集合配置进行 Ed25519 策略签名校验（`--witness-set-policy` +
  `--witness-set-policy-public-key`），并用策略序列状态持久化阻止签名策略回滚/同序列分叉；
- v0.5.51：支持策略签名密钥信任集配置（`--witness-set-policy-trust-config`），区分 active、
  previous_public_only 与 revoked 策略签名公钥，实现策略签名密钥轮换与吊销失败关闭；
- v0.5.62：锚钉扎策略状态外部锚新增序列链（`anchor_sequence` / `previous_anchor_sha256`）
  与持久化锚防回滚状态（`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state`），
  阻止状态锚整体回放到旧合法锚；
- v0.5.61：锚钉扎策略状态新增根钥签名外部锚
  （`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor` +
  `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature`），
  锚定最低策略序号与策略摘要地板，阻止策略与策略状态一起回滚到旧合法策略；
- v0.5.60：新增部署级外部锚钉扎策略签名信封与持久化防回滚状态
  （`--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy` +
  `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature` +
  `--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state`），
  将严格 active、最低锚序号与锚摘要钉扎固化为根钥离线签名策略，
  拒绝策略回滚、同序号分叉、跳号与前序摘要失配，且与原始钉扎参数冲突时失败关闭；
- v0.5.59：严格 active 根钥开关（`--require-active-witness-set-policy-trust-bundle-trust-root`）
  现在同时校验外部锚离线签名者必须为 active 根钥，拒绝 previous_public_only 与 revoked；
  新增部署级外部锚钉扎（`--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence`
  与 `--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256`），
  要求链式锚序号不低于最低值且锚摘要精确匹配，失败时启动失败关闭且不改写任何状态文件；
- v0.5.58：支持外部签名锚序列链（可选 `anchor_sequence` +
  `previous_anchor_sha256`）与持久化锚防回滚状态
  （`--witness-set-policy-trust-bundle-trust-root-state-anchor-state`），
  拒绝锚回滚、同序号分叉、跳号、前序摘要失配与锚地板回退，保留 v0.5.57 未链接锚兼容；
- v0.5.57：支持信任根公钥策略配置防回滚状态外部最低序号锚与离线根钥签名
  （`--witness-set-policy-trust-bundle-trust-root-state-anchor` +
  `--witness-set-policy-trust-bundle-trust-root-state-anchor-signature`），
  配置外部锚时要求本地状态文件存在，以锚地板约束状态/配置序号并拒绝锚地板回滚、
  删除状态重置与分叉；
- v0.5.56：支持根公钥策略配置序列链（`root_config_sequence` +
  `previous_root_config_sha256`）与持久化防回滚状态
  （`--witness-set-policy-trust-bundle-trust-root-state`），拒绝回滚、同序号分叉、
  跳号与前序摘要失配；
- v0.5.55：支持信任根签名根公钥策略配置（`--witness-set-policy-trust-bundle-trust-root-config`），
  以 active/previous_public_only/revoked 状态管理根公钥轮换与吊销，暴露根配置摘要、
  active 根钥与签名者根钥状态，并支持 `--require-active-witness-set-policy-trust-bundle-trust-root`
  严格模式拒绝非 active 根钥签名；
- v0.5.54：支持信任集信封签名密钥信任根的 Ed25519 离线签名与根公钥钉扎
  （`--witness-set-policy-trust-bundle-trust-config-signature` +
  `--witness-set-policy-trust-bundle-trust-root-public-key`，可重复钉扎多根公钥），
  绑定信任根摘要并拒绝未知根密钥/摘要不符/签名篡改；
- v0.5.53：支持信任集信封签名密钥多公钥信任根（`--witness-set-policy-trust-bundle-trust-config`），
  以 active/previous_public_only/revoked 状态完成信封签名密钥轮换、吊销与摘要绑定，
  并在 `/healthz` 暴露信任根模式、签名者状态与信任根摘要；
- v0.5.52：支持策略签名密钥信任集离线签名信封（`--witness-set-policy-trust-bundle`），
  由独立钉扎公钥验证信任集摘要与 bundle_sequence 状态防回滚/分叉，补齐信任集分发完整性；
- 可选将每份回执保存为独立 JSON 文件供离线验签。

失败关闭：账本损坏、检查点缺失/回退/签名不符、见证回执无效/回滚/分叉/不可达/不足法定人数、
回执签名失败或参数非法时退出/报错，不静默接收。
"""
from __future__ import annotations

import argparse
import base64
import hmac
import json
import os
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

try:
    import external_anchor as anchor
    import transparency_log_monitor as monitor
except ImportError:  # pragma: no cover - script execution fallback
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import external_anchor as anchor
    import transparency_log_monitor as monitor

SERVICE_VERSION = "0.23.0"
RECEIVER_LEDGER_RECORD_VERSION = 1
RECEIVER_LEDGER_RECORD_TYPE = "frame_pilot_monitor_alert_receiver_ledger_record"
RECEIPT_VERSION = 1
RECEIPT_TYPE = "frame_pilot_monitor_alert_receipt"
CHECKPOINT_VERSION = 1
CHECKPOINT_TYPE = "frame_pilot_monitor_alert_receiver_checkpoint"
CHECKPOINT_WITNESS_RECEIPT_VERSION = 1
CHECKPOINT_WITNESS_RECEIPT_TYPE = "frame_pilot_monitor_alert_checkpoint_witness_receipt"
CHECKPOINT_WITNESS_SET_VERSION = 1
CHECKPOINT_WITNESS_SET_TYPE = "frame_pilot_monitor_alert_checkpoint_witness_set"
CHECKPOINT_WITNESS_PATH = "/v1/anchor"
WITNESS_SET_FIELDS = {
    "witness_set_version",
    "witness_set_type",
    "quorum",
    "witnesses",
}
WITNESS_ENTRY_FIELDS = {
    "witness_id",
    "url",
    "public_key_file",
    "token_env",
    "timeout",
    "bootstrap",
}
WITNESS_ENTRY_REQUIRED_FIELDS = {"witness_id", "url", "public_key_file"}
WITNESS_SET_POLICY_VERSION = 1
WITNESS_SET_POLICY_TYPE = "frame_pilot_monitor_alert_checkpoint_witness_set_policy"
WITNESS_SET_POLICY_FIELDS = {
    "policy_version",
    "policy_type",
    "policy_id",
    "policy_sequence",
    "issued_at",
    "config_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_STATE_VERSION = 1
WITNESS_SET_POLICY_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_state"
)
WITNESS_SET_POLICY_STATE_FIELDS = {
    "state_version",
    "state_type",
    "policy_id",
    "policy_sequence",
    "policy_sha256",
    "config_sha256",
    "signer_key_id",
    "updated_at",
    "state_sha256",
}
WITNESS_SET_POLICY_TRUST_CONFIG_VERSION = 1
WITNESS_SET_POLICY_TRUST_CONFIG_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_config"
)
WITNESS_SET_POLICY_TRUST_CONFIG_FIELDS = {
    "trust_config_version",
    "trust_config_type",
    "active_key_id",
    "keys",
}
WITNESS_SET_POLICY_TRUST_KEY_FIELDS = {
    "key_id",
    "public_key_file",
    "status",
    "revoked_at",
    "revocation_reason",
}
WITNESS_SET_POLICY_TRUST_KEY_REQUIRED_FIELDS = {
    "key_id",
    "public_key_file",
    "status",
}
WITNESS_SET_POLICY_TRUST_KEY_STATUSES = {
    "active",
    "previous_public_only",
    "revoked",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_trust_config"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_FIELDS = {
    "trust_config_version",
    "trust_config_type",
    "active_key_id",
    "keys",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_config_signature"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_FIELDS = {
    "signature_version",
    "signature_type",
    "trust_config_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_config_signature_root_config"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_FIELDS = {
    "root_config_version",
    "root_config_type",
    "active_key_id",
    "keys",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_CHAIN_FIELDS = {
    "root_config_sequence",
    "previous_root_config_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_FIELDS = {
    "state_version",
    "state_type",
    "root_config_sequence",
    "root_config_sha256",
    "active_key_id",
    "updated_at",
    "state_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_CHAIN_FIELDS = {
    "anchor_sequence",
    "previous_anchor_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_FIELDS = {
    "anchor_version",
    "anchor_type",
    "min_root_config_sequence",
    "root_config_sha256",
    "active_key_id",
    "updated_at",
    "anchor_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_state"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_FIELDS = {
    "state_version",
    "state_type",
    "anchor_sequence",
    "min_root_config_sequence",
    "anchor_sha256",
    "root_config_sha256",
    "active_key_id",
    "updated_at",
    "state_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_signature"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_FIELDS = {
    "signature_version",
    "signature_type",
    "anchor_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_FIELDS = {
    "pin_policy_version",
    "pin_policy_type",
    "pin_policy_sequence",
    "previous_pin_policy_sha256",
    "require_active_root",
    "anchor_min_sequence",
    "anchor_expect_sha256",
    "updated_at",
    "pin_policy_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy_signature"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_FIELDS = {
    "signature_version",
    "signature_type",
    "pin_policy_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy_state"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_FIELDS = {
    "state_version",
    "state_type",
    "pin_policy_sequence",
    "pin_policy_sha256",
    "require_active_root",
    "anchor_min_sequence",
    "anchor_expect_sha256",
    "updated_at",
    "state_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy_state_anchor"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_FIELDS = {
    "anchor_version",
    "anchor_type",
    "min_pin_policy_sequence",
    "pin_policy_sha256",
    "updated_at",
    "anchor_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_CHAIN_FIELDS = {
    "anchor_sequence",
    "previous_anchor_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy_state_anchor_state"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_FIELDS = {
    "state_version",
    "state_type",
    "anchor_sequence",
    "min_pin_policy_sequence",
    "pin_policy_sha256",
    "anchor_sha256",
    "updated_at",
    "state_sha256",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_"
    "trust_root_config_state_anchor_pin_policy_state_anchor_signature"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_FIELDS = {
    "signature_version",
    "signature_type",
    "anchor_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_FIELDS = {
    "bundle_version",
    "bundle_type",
    "bundle_id",
    "bundle_sequence",
    "issued_at",
    "trust_config_sha256",
    "signer_key_id",
    "signature_algorithm",
    "signature",
}
WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_VERSION = 1
WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_TYPE = (
    "frame_pilot_monitor_alert_checkpoint_witness_set_policy_trust_bundle_state"
)
WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_FIELDS = {
    "state_version",
    "state_type",
    "bundle_id",
    "bundle_sequence",
    "bundle_sha256",
    "trust_config_sha256",
    "signer_key_id",
    "updated_at",
    "state_sha256",
}
DEFAULT_LISTEN = "127.0.0.1:18446"
DEFAULT_MAX_BODY_BYTES = 1_048_576
ALERT_PATH = "/v1/alert"
HEALTH_PATH = "/healthz"
ZERO_HASH = "0" * 64

LEDGER_RECORD_FIELDS = {
    "record_version",
    "record_type",
    "ledger_seq",
    "recorded_at",
    "disposition",
    "alert_sha256",
    "envelope_sha256",
    "sender_key_id",
    "exit_code",
    "log_id",
    "receipt_sha256",
    "prev_hash",
    "record_hash",
}

RECEIPT_FIELDS = {
    "receipt_version",
    "receipt_type",
    "disposition",
    "alert_sha256",
    "envelope_sha256",
    "sender_key_id",
    "exit_code",
    "log_id",
    "received_at",
    "receiver_key_id",
    "receipt_sha256",
    "signature_algorithm",
    "signature",
}

CHECKPOINT_FIELDS = {
    "checkpoint_version",
    "checkpoint_type",
    "records",
    "last_seq",
    "accepted",
    "duplicates",
    "head_hash",
    "updated_at",
    "receiver_key_id",
    "checkpoint_sha256",
    "signature_algorithm",
    "signature",
}

CHECKPOINT_WITNESS_RECEIPT_FIELDS = {
    "receipt_version",
    "receipt_type",
    "witness_id",
    "witness_key_id",
    "witness_seq",
    "witnessed_at",
    "receiver_key_id",
    "checkpoint_sha256",
    "checkpoint_records",
    "checkpoint_last_seq",
    "checkpoint_accepted",
    "checkpoint_duplicates",
    "checkpoint_head_hash",
    "checkpoint_updated_at",
    "receipt_sha256",
    "signature_algorithm",
    "signature",
}

DISPOSITIONS = ("accepted", "duplicate")


def default_checkpoint_path(ledger_path: str | Path) -> Path:
    """默认检查点路径：与账本同目录的 `<ledger>.checkpoint.json`。"""
    return Path(str(Path(ledger_path).expanduser()) + ".checkpoint.json")


def _validate_iso_utc(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} must be an ISO-8601 UTC timestamp")
    try:
        anchor._parse_iso_utc(value, field)
    except ValueError as exc:
        raise ValueError(str(exc)) from exc
    return value


def _validate_hex64(value: Any, field: str) -> str:
    if not isinstance(value, str) or not anchor._is_hex64(value):
        raise ValueError(f"{field} must be 64 lowercase hex characters")
    return value


def _validate_key_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not anchor.KEY_ID_RE.fullmatch(value):
        raise ValueError(f"{field} malformed")
    return value


def _validate_log_id(value: Any, field: str) -> str | None:
    if value is not None and (
        not isinstance(value, str) or not value or len(value) > 256
    ):
        raise ValueError(f"{field} must be a non-empty string or null")
    return value


def validate_alert_receipt(doc: Any) -> dict[str, Any]:
    """严格校验接收回执结构；摘要与签名匹配由 verify 阶段校验。"""
    if not isinstance(doc, dict):
        raise ValueError("monitor alert receipt must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(RECEIPT_FIELDS - fields)
    extra = sorted(fields - RECEIPT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor alert receipt " + "; ".join(details))
    if doc["receipt_version"] != RECEIPT_VERSION:
        raise ValueError("unsupported monitor alert receipt_version")
    if doc["receipt_type"] != RECEIPT_TYPE:
        raise ValueError("unsupported monitor alert receipt_type")
    if doc["disposition"] not in DISPOSITIONS:
        raise ValueError("monitor alert receipt disposition must be accepted or duplicate")
    _validate_hex64(doc["alert_sha256"], "monitor alert receipt alert_sha256")
    _validate_hex64(doc["envelope_sha256"], "monitor alert receipt envelope_sha256")
    _validate_key_id(doc["sender_key_id"], "monitor alert receipt sender_key_id")
    if not isinstance(doc["exit_code"], int) or isinstance(doc["exit_code"], bool) or doc["exit_code"] not in (1, 2):
        raise ValueError("monitor alert receipt exit_code must be 1 or 2")
    _validate_log_id(doc["log_id"], "monitor alert receipt log_id")
    _validate_iso_utc(doc["received_at"], "monitor alert receipt received_at")
    _validate_key_id(doc["receiver_key_id"], "monitor alert receipt receiver_key_id")
    _validate_hex64(doc["receipt_sha256"], "monitor alert receipt receipt_sha256")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("monitor alert receipt signature_algorithm must be ed25519")
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError("monitor alert receipt signature must be a non-empty base64 string")
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError("monitor alert receipt signature must be valid base64") from exc
    return doc


def alert_receipt_sha256(doc: dict[str, Any]) -> str:
    """回执摘要：对除 receipt_sha256 与 signature 外的规范 JSON 求 SHA-256。"""
    validate_alert_receipt(doc)
    body = {
        k: v
        for k, v in doc.items()
        if k not in ("receipt_sha256", "signature")
    }
    return monitor._sha256_doc(body)


def build_alert_receipt(
    envelope: dict[str, Any],
    receipt_key: Any,
    receipt_key_id: str,
    *,
    disposition: str,
    received_at: str,
) -> dict[str, Any]:
    """由接收方 Ed25519 私钥签发接收回执，绑定告警信封与处理结果。"""
    monitor.validate_monitor_alert_envelope(envelope)
    if disposition not in DISPOSITIONS:
        raise ValueError("monitor alert receipt disposition must be accepted or duplicate")
    _validate_key_id(receipt_key_id, "monitor alert receipt receiver_key_id")
    _validate_iso_utc(received_at, "monitor alert receipt received_at")
    alert = envelope["alert"]
    doc: dict[str, Any] = {
        "receipt_version": RECEIPT_VERSION,
        "receipt_type": RECEIPT_TYPE,
        "disposition": disposition,
        "alert_sha256": envelope["alert_sha256"],
        "envelope_sha256": monitor._sha256_doc(envelope),
        "sender_key_id": envelope["sender_key_id"],
        "exit_code": alert["exit_code"],
        "log_id": alert["log_id"],
        "received_at": received_at,
        "receiver_key_id": receipt_key_id,
        "signature_algorithm": "ed25519",
    }
    doc["receipt_sha256"] = monitor._sha256_doc(doc)
    signature = receipt_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_alert_receipt(doc)


def verify_alert_receipt(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    envelope: dict[str, Any] | None = None,
    expected_alert_sha256: str | None = None,
    expected_disposition: str | None = None,
) -> dict[str, Any]:
    """校验接收回执签名、摘要、key_id、可选信封绑定与期望值。"""
    validate_alert_receipt(doc)
    if expected_alert_sha256 is not None:
        _validate_hex64(expected_alert_sha256, "expected alert_sha256")
    if expected_disposition is not None and expected_disposition not in DISPOSITIONS:
        raise ValueError("expected disposition must be accepted or duplicate")
    errors: list[str] = []
    computed_receipt_sha = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k not in ("receipt_sha256", "signature")}
    )
    receipt_sha_matches = doc["receipt_sha256"] == computed_receipt_sha
    if not receipt_sha_matches:
        errors.append("monitor alert receipt receipt_sha256 mismatch")
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("monitor alert receipt signature invalid")
    except Exception:
        errors.append("monitor alert receipt signature invalid")
    key_id_matches = doc["receiver_key_id"] == public_key_id
    if not key_id_matches:
        errors.append(
            "monitor alert receipt receiver_key_id "
            f"{doc['receiver_key_id']} does not match public key {public_key_id}"
        )
    envelope_matches: bool | None = None
    if envelope is not None:
        monitor.validate_monitor_alert_envelope(envelope)
        expected_envelope_sha = monitor._sha256_doc(envelope)
        envelope_matches = bool(
            doc["alert_sha256"] == envelope["alert_sha256"]
            and doc["envelope_sha256"] == expected_envelope_sha
            and doc["sender_key_id"] == envelope["sender_key_id"]
            and doc["exit_code"] == envelope["alert"]["exit_code"]
            and doc["log_id"] == envelope["alert"]["log_id"]
        )
        if not envelope_matches:
            errors.append("monitor alert receipt does not match supplied envelope")
    alert_sha_matches = True
    if expected_alert_sha256 is not None and doc["alert_sha256"] != expected_alert_sha256:
        alert_sha_matches = False
        errors.append(
            "monitor alert receipt alert_sha256 mismatch with expected value: "
            f"expected {expected_alert_sha256}, got {doc['alert_sha256']}"
        )
    disposition_matches = True
    if expected_disposition is not None and doc["disposition"] != expected_disposition:
        disposition_matches = False
        errors.append(
            "monitor alert receipt disposition mismatch: "
            f"expected {expected_disposition}, got {doc['disposition']}"
        )
    valid = bool(
        signature_valid
        and key_id_matches
        and receipt_sha_matches
        and not errors
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "key_id_matches": key_id_matches,
        "receipt_sha256_matches": receipt_sha_matches,
        "receipt_sha256": doc["receipt_sha256"],
        "computed_receipt_sha256": computed_receipt_sha,
        "disposition": doc["disposition"],
        "alert_sha256": doc["alert_sha256"],
        "envelope_sha256": doc["envelope_sha256"],
        "sender_key_id": doc["sender_key_id"],
        "exit_code": doc["exit_code"],
        "log_id": doc["log_id"],
        "received_at": doc["received_at"],
        "receiver_key_id": doc["receiver_key_id"],
        "envelope_matches": envelope_matches,
        "expected_alert_sha256_matches": alert_sha_matches,
        "expected_disposition_matches": disposition_matches,
        "errors": errors,
    }


def _ledger_record_payload(record: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in record.items() if k != "record_hash"}


def build_ledger_record(
    *,
    ledger_seq: int,
    recorded_at: str,
    disposition: str,
    envelope: dict[str, Any],
    receipt: dict[str, Any],
    prev_hash: str,
) -> dict[str, Any]:
    """构造接收账本记录并计算 record_hash（不含 record_hash 的规范 JSON 摘要）。"""
    monitor.validate_monitor_alert_envelope(envelope)
    validate_alert_receipt(receipt)
    if not isinstance(ledger_seq, int) or isinstance(ledger_seq, bool) or ledger_seq < 1:
        raise ValueError("ledger_seq must be a positive integer")
    if disposition not in DISPOSITIONS:
        raise ValueError("disposition must be accepted or duplicate")
    _validate_iso_utc(recorded_at, "recorded_at")
    _validate_hex64(prev_hash, "prev_hash")
    if receipt["disposition"] != disposition:
        raise ValueError("receipt disposition mismatch")
    if receipt["alert_sha256"] != envelope["alert_sha256"]:
        raise ValueError("receipt alert_sha256 mismatch")
    record: dict[str, Any] = {
        "record_version": RECEIVER_LEDGER_RECORD_VERSION,
        "record_type": RECEIVER_LEDGER_RECORD_TYPE,
        "ledger_seq": ledger_seq,
        "recorded_at": recorded_at,
        "disposition": disposition,
        "alert_sha256": envelope["alert_sha256"],
        "envelope_sha256": receipt["envelope_sha256"],
        "sender_key_id": envelope["sender_key_id"],
        "exit_code": envelope["alert"]["exit_code"],
        "log_id": envelope["alert"]["log_id"],
        "receipt_sha256": receipt["receipt_sha256"],
        "prev_hash": prev_hash,
    }
    record["record_hash"] = monitor._sha256_doc(record)
    return record


def validate_ledger_record_structure(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("monitor alert receiver ledger record must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(LEDGER_RECORD_FIELDS - fields)
    extra = sorted(fields - LEDGER_RECORD_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor alert receiver ledger record " + "; ".join(details))
    if doc["record_version"] != RECEIVER_LEDGER_RECORD_VERSION:
        raise ValueError("unsupported monitor alert receiver ledger record_version")
    if doc["record_type"] != RECEIVER_LEDGER_RECORD_TYPE:
        raise ValueError("unsupported monitor alert receiver ledger record_type")
    if not isinstance(doc["ledger_seq"], int) or isinstance(doc["ledger_seq"], bool) or doc["ledger_seq"] < 1:
        raise ValueError("monitor alert receiver ledger_seq must be a positive integer")
    _validate_iso_utc(doc["recorded_at"], "monitor alert receiver ledger recorded_at")
    if doc["disposition"] not in DISPOSITIONS:
        raise ValueError("monitor alert receiver ledger disposition must be accepted or duplicate")
    _validate_hex64(doc["alert_sha256"], "monitor alert receiver ledger alert_sha256")
    _validate_hex64(doc["envelope_sha256"], "monitor alert receiver ledger envelope_sha256")
    _validate_key_id(doc["sender_key_id"], "monitor alert receiver ledger sender_key_id")
    if not isinstance(doc["exit_code"], int) or isinstance(doc["exit_code"], bool) or doc["exit_code"] not in (1, 2):
        raise ValueError("monitor alert receiver ledger exit_code must be 1 or 2")
    _validate_log_id(doc["log_id"], "monitor alert receiver ledger log_id")
    _validate_hex64(doc["receipt_sha256"], "monitor alert receiver ledger receipt_sha256")
    _validate_hex64(doc["prev_hash"], "monitor alert receiver ledger prev_hash")
    _validate_hex64(doc["record_hash"], "monitor alert receiver ledger record_hash")
    return doc


def inspect_alert_receiver_ledger(path: str | Path | None) -> dict[str, Any]:
    """离线检查接收账本哈希链与 accepted/duplicate 幂等语义，不抛结构异常。"""
    result: dict[str, Any] = {
        "valid": False,
        "exists": False,
        "records": 0,
        "last_seq": 0,
        "accepted": 0,
        "duplicates": 0,
        "head_hash": ZERO_HASH,
        "errors": [],
        "receipt_records": {},
    }
    if path is None:
        result["valid"] = True
        return result
    ledger_path = Path(path).expanduser()
    if not ledger_path.exists():
        result["valid"] = True
        return result
    result["exists"] = True
    seen_accepted: set[str] = set()
    prev_hash = ZERO_HASH
    seq = 0
    try:
        lines = ledger_path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        result["errors"].append(f"failed to read monitor alert receiver ledger: {exc}")
        return result
    for index, line in enumerate(lines, start=1):
        if not line.strip():
            result["errors"].append(f"line {index}: blank line in append-only ledger")
            continue
        try:
            doc = json.loads(line)
        except json.JSONDecodeError as exc:
            result["errors"].append(f"line {index}: invalid JSON ({exc.msg})")
            continue
        try:
            validate_ledger_record_structure(doc)
        except ValueError as exc:
            result["errors"].append(f"line {index}: {exc}")
            continue
        if doc["ledger_seq"] != seq + 1:
            result["errors"].append(
                f"line {index}: ledger_seq {doc['ledger_seq']} != expected {seq + 1}"
            )
        if doc["prev_hash"] != prev_hash:
            result["errors"].append(f"line {index}: prev_hash does not link to previous record")
        computed = monitor._sha256_doc(_ledger_record_payload(doc))
        if doc["record_hash"] != computed:
            result["errors"].append(f"line {index}: record_hash mismatch")
        alert_sha = doc["alert_sha256"]
        if doc["disposition"] == "accepted":
            if alert_sha in seen_accepted:
                result["errors"].append(f"line {index}: duplicate accepted alert_sha256")
            seen_accepted.add(alert_sha)
            result["accepted"] += 1
        else:
            if alert_sha not in seen_accepted:
                result["errors"].append(f"line {index}: duplicate before accepted alert_sha256")
            result["duplicates"] += 1
        if doc["receipt_sha256"] in result["receipt_records"]:
            result["errors"].append(f"line {index}: duplicate receipt_sha256")
        result["receipt_records"][doc["receipt_sha256"]] = {
            "ledger_seq": doc["ledger_seq"],
            "disposition": doc["disposition"],
            "alert_sha256": doc["alert_sha256"],
            "envelope_sha256": doc["envelope_sha256"],
            "record_hash": doc["record_hash"],
        }
        prev_hash = doc["record_hash"]
        seq += 1
    result["records"] = seq
    result["last_seq"] = seq
    result["head_hash"] = prev_hash
    result["valid"] = not result["errors"]
    return result


def load_alert_receiver_ledger(path: str | Path | None) -> dict[str, Any]:
    """启动/写入前加载账本；任何不合法都失败关闭。"""
    info = inspect_alert_receiver_ledger(path)
    if not info["valid"]:
        raise ValueError(
            "monitor alert receiver ledger invalid: " + "; ".join(info["errors"][:5])
        )
    info["accepted_alert_shas"] = {
        entry["alert_sha256"]
        for entry in info["receipt_records"].values()
        if entry["disposition"] == "accepted"
    }
    return info


def _write_receipt_file(receipt_dir: Path, receipt: dict[str, Any], ledger_seq: int) -> Path:
    receipt_dir.mkdir(parents=True, exist_ok=True)
    path = receipt_dir / (
        f"receipt-{ledger_seq:06d}-{receipt['receipt_sha256'][:12]}.json"
    )
    payload = json.dumps(receipt, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(dir=str(receipt_dir), prefix=".receipt-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return path


def validate_alert_receiver_checkpoint(doc: Any) -> dict[str, Any]:
    """严格校验接收账本签名检查点结构；摘要与签名由 verify 阶段校验。"""
    if not isinstance(doc, dict):
        raise ValueError("monitor alert receiver checkpoint must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(CHECKPOINT_FIELDS - fields)
    extra = sorted(fields - CHECKPOINT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("monitor alert receiver checkpoint " + "; ".join(details))
    if doc["checkpoint_version"] != CHECKPOINT_VERSION:
        raise ValueError("unsupported monitor alert receiver checkpoint_version")
    if doc["checkpoint_type"] != CHECKPOINT_TYPE:
        raise ValueError("unsupported monitor alert receiver checkpoint_type")
    for field in ("records", "last_seq", "accepted", "duplicates"):
        value = doc[field]
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            raise ValueError(
                f"monitor alert receiver checkpoint {field} must be a non-negative integer"
            )
    if doc["last_seq"] != doc["records"]:
        raise ValueError(
            "monitor alert receiver checkpoint last_seq must equal records"
        )
    if doc["accepted"] + doc["duplicates"] != doc["records"]:
        raise ValueError(
            "monitor alert receiver checkpoint accepted + duplicates must equal records"
        )
    _validate_hex64(doc["head_hash"], "monitor alert receiver checkpoint head_hash")
    if doc["records"] == 0 and doc["head_hash"] != ZERO_HASH:
        raise ValueError(
            "monitor alert receiver checkpoint empty ledger head_hash must be 64 zeros"
        )
    if doc["records"] > 0 and doc["head_hash"] == ZERO_HASH:
        raise ValueError(
            "monitor alert receiver checkpoint non-empty head_hash must not be zeros"
        )
    _validate_iso_utc(
        doc["updated_at"], "monitor alert receiver checkpoint updated_at"
    )
    _validate_key_id(
        doc["receiver_key_id"], "monitor alert receiver checkpoint receiver_key_id"
    )
    _validate_hex64(
        doc["checkpoint_sha256"], "monitor alert receiver checkpoint checkpoint_sha256"
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "monitor alert receiver checkpoint signature_algorithm must be ed25519"
        )
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError(
            "monitor alert receiver checkpoint signature must be a non-empty base64 string"
        )
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError(
            "monitor alert receiver checkpoint signature must be valid base64"
        ) from exc
    return doc


def alert_receiver_checkpoint_sha256(doc: dict[str, Any]) -> str:
    """检查点摘要：除 checkpoint_sha256 与 signature 外规范 JSON 的 SHA-256。"""
    validate_alert_receiver_checkpoint(doc)
    body = {
        k: v
        for k, v in doc.items()
        if k not in ("checkpoint_sha256", "signature")
    }
    return monitor._sha256_doc(body)


def build_alert_receiver_checkpoint(
    *,
    records: int,
    last_seq: int,
    accepted: int,
    duplicates: int,
    head_hash: str,
    receipt_key: Any,
    receipt_key_id: str,
    updated_at: str,
) -> dict[str, Any]:
    """由接收方 Ed25519 私钥签发账本检查点，绑定记录数、计数与链头哈希。"""
    _validate_key_id(receipt_key_id, "monitor alert receiver checkpoint receiver_key_id")
    _validate_iso_utc(updated_at, "monitor alert receiver checkpoint updated_at")
    doc: dict[str, Any] = {
        "checkpoint_version": CHECKPOINT_VERSION,
        "checkpoint_type": CHECKPOINT_TYPE,
        "records": records,
        "last_seq": last_seq,
        "accepted": accepted,
        "duplicates": duplicates,
        "head_hash": head_hash,
        "updated_at": updated_at,
        "receiver_key_id": receipt_key_id,
        "signature_algorithm": "ed25519",
    }
    validate_alert_receiver_checkpoint({**doc, "checkpoint_sha256": "0" * 64, "signature": "AA=="})
    doc["checkpoint_sha256"] = monitor._sha256_doc(doc)
    signature = receipt_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_alert_receiver_checkpoint(doc)


def verify_alert_receiver_checkpoint(
    doc: dict[str, Any], public_key: Any, public_key_id: str
) -> dict[str, Any]:
    """离线校验检查点摘要、Ed25519 签名与 receiver_key_id。"""
    validate_alert_receiver_checkpoint(doc)
    errors: list[str] = []
    computed_sha = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k not in ("checkpoint_sha256", "signature")}
    )
    sha_matches = doc["checkpoint_sha256"] == computed_sha
    if not sha_matches:
        errors.append("monitor alert receiver checkpoint checkpoint_sha256 mismatch")
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("monitor alert receiver checkpoint signature invalid")
    except Exception:
        errors.append("monitor alert receiver checkpoint signature invalid")
    key_id_matches = doc["receiver_key_id"] == public_key_id
    if not key_id_matches:
        errors.append(
            "monitor alert receiver checkpoint receiver_key_id "
            f"{doc['receiver_key_id']} does not match public key {public_key_id}"
        )
    valid = bool(signature_valid and key_id_matches and sha_matches and not errors)
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "key_id_matches": key_id_matches,
        "checkpoint_sha256_matches": sha_matches,
        "checkpoint_sha256": doc["checkpoint_sha256"],
        "computed_checkpoint_sha256": computed_sha,
        "records": doc["records"],
        "last_seq": doc["last_seq"],
        "accepted": doc["accepted"],
        "duplicates": doc["duplicates"],
        "head_hash": doc["head_hash"],
        "updated_at": doc["updated_at"],
        "receiver_key_id": doc["receiver_key_id"],
        "errors": errors,
    }


def _write_checkpoint_file(path: Path, doc: dict[str, Any]) -> Path:
    validate_alert_receiver_checkpoint(doc)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".checkpoint-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return path


def inspect_alert_receiver_checkpoint(
    path: str | Path, public_key: Any, public_key_id: str
) -> dict[str, Any]:
    """读取并校验检查点；任何结构、摘要、签名或 key_id 问题都失败关闭。"""
    result: dict[str, Any] = {
        "valid": False,
        "exists": False,
        "records": 0,
        "last_seq": 0,
        "accepted": 0,
        "duplicates": 0,
        "head_hash": ZERO_HASH,
        "updated_at": None,
        "receiver_key_id": None,
        "checkpoint_sha256": None,
        "document": None,
        "errors": [],
    }
    checkpoint_path = Path(path).expanduser()
    if not checkpoint_path.exists():
        result["errors"].append("monitor alert receiver checkpoint does not exist")
        return result
    result["exists"] = True
    try:
        raw = checkpoint_path.read_text(encoding="utf-8")
        doc = json.loads(raw)
    except (OSError, json.JSONDecodeError) as exc:
        result["errors"].append(
            f"failed to read monitor alert receiver checkpoint: {exc}"
        )
        return result
    try:
        validate_alert_receiver_checkpoint(doc)
    except ValueError as exc:
        result["errors"].append(str(exc))
        return result
    verified = verify_alert_receiver_checkpoint(doc, public_key, public_key_id)
    result.update(
        {
            "valid": verified["valid"],
            "records": verified["records"],
            "last_seq": verified["last_seq"],
            "accepted": verified["accepted"],
            "duplicates": verified["duplicates"],
            "head_hash": verified["head_hash"],
            "updated_at": verified["updated_at"],
            "receiver_key_id": verified["receiver_key_id"],
            "checkpoint_sha256": verified["checkpoint_sha256"],
            "document": doc,
            "errors": list(verified["errors"]),
        }
    )
    return result


def _ledger_snapshot_at(
    ledger_info: dict[str, Any], records: int
) -> dict[str, Any] | None:
    """从已校验账本中提取前 records 条的前缀快照；不足或不连续返回 None。"""
    if records == 0:
        return {
            "records": 0,
            "last_seq": 0,
            "accepted": 0,
            "duplicates": 0,
            "head_hash": ZERO_HASH,
        }
    if records > ledger_info["records"]:
        return None
    entries = [
        entry
        for entry in ledger_info["receipt_records"].values()
        if entry["ledger_seq"] <= records
    ]
    if len(entries) != records:
        return None
    head_entry = next(
        (entry for entry in entries if entry["ledger_seq"] == records), None
    )
    if head_entry is None:
        return None
    return {
        "records": records,
        "last_seq": records,
        "accepted": sum(1 for entry in entries if entry["disposition"] == "accepted"),
        "duplicates": sum(
            1 for entry in entries if entry["disposition"] == "duplicate"
        ),
        "head_hash": head_entry["record_hash"],
    }


def compare_checkpoint_to_ledger(
    checkpoint_report: dict[str, Any], ledger_info: dict[str, Any]
) -> dict[str, Any]:
    """比较签名检查点与账本；区分完全一致、账本领先（可前向恢复）与截断/分叉。"""
    keys = ("records", "last_seq", "accepted", "duplicates", "head_hash")
    checkpoint_snapshot = {key: checkpoint_report[key] for key in keys}
    ledger_snapshot = {key: ledger_info[key] for key in keys}
    exact = checkpoint_snapshot == ledger_snapshot
    ledger_ahead = ledger_info["records"] > checkpoint_report["records"]
    ledger_behind = ledger_info["records"] < checkpoint_report["records"]
    prefix_matches: bool | None = None
    mismatches: list[str] = []
    if ledger_ahead:
        prefix = _ledger_snapshot_at(ledger_info, checkpoint_report["records"])
        prefix_matches = prefix == checkpoint_snapshot
    if not exact:
        if ledger_behind:
            mismatches.append(
                "receiver ledger truncated behind signed checkpoint: "
                f"ledger records {ledger_info['records']} < checkpoint records "
                f"{checkpoint_report['records']}"
            )
        elif ledger_ahead and not prefix_matches:
            mismatches.append(
                "signed checkpoint is not a valid prefix of receiver ledger"
            )
        else:
            for key in keys:
                if ledger_snapshot[key] != checkpoint_snapshot[key]:
                    mismatches.append(
                        f"{key} mismatch: ledger {ledger_snapshot[key]} != checkpoint "
                        f"{checkpoint_snapshot[key]}"
                    )
    return {
        "exact": exact,
        "ledger_ahead": ledger_ahead,
        "ledger_behind": ledger_behind,
        "prefix_matches": prefix_matches,
        "ledger_records": ledger_info["records"],
        "checkpoint_records": checkpoint_report["records"],
        "mismatches": mismatches,
    }


class CheckpointWitnessError(ValueError):
    """检查点外部见证失败关闭异常（不可达、回执无效、回滚或分叉）。"""


def _validate_nonneg_int(value: Any, field: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field} must be a non-negative integer")
    return value


def validate_checkpoint_witness_receipt(doc: Any) -> dict[str, Any]:
    """严格校验检查点见证回执结构；摘要与签名匹配由 verify 阶段校验。"""
    if not isinstance(doc, dict):
        raise ValueError("checkpoint witness receipt must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(CHECKPOINT_WITNESS_RECEIPT_FIELDS - fields)
    extra = sorted(fields - CHECKPOINT_WITNESS_RECEIPT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("checkpoint witness receipt " + "; ".join(details))
    if doc["receipt_version"] != CHECKPOINT_WITNESS_RECEIPT_VERSION:
        raise ValueError("unsupported checkpoint witness receipt_version")
    if doc["receipt_type"] != CHECKPOINT_WITNESS_RECEIPT_TYPE:
        raise ValueError("unsupported checkpoint witness receipt_type")
    if (
        not isinstance(doc["witness_id"], str)
        or not doc["witness_id"]
        or len(doc["witness_id"]) > 256
    ):
        raise ValueError("checkpoint witness witness_id must be a non-empty string")
    _validate_key_id(doc["witness_key_id"], "checkpoint witness witness_key_id")
    _validate_nonneg_int(doc["witness_seq"], "checkpoint witness witness_seq")
    if doc["witness_seq"] < 1:
        raise ValueError("checkpoint witness witness_seq must be at least 1")
    _validate_iso_utc(doc["witnessed_at"], "checkpoint witness witnessed_at")
    _validate_key_id(doc["receiver_key_id"], "checkpoint witness receiver_key_id")
    _validate_hex64(doc["checkpoint_sha256"], "checkpoint witness checkpoint_sha256")
    records = _validate_nonneg_int(
        doc["checkpoint_records"], "checkpoint witness checkpoint_records"
    )
    last_seq = _validate_nonneg_int(
        doc["checkpoint_last_seq"], "checkpoint witness checkpoint_last_seq"
    )
    accepted = _validate_nonneg_int(
        doc["checkpoint_accepted"], "checkpoint witness checkpoint_accepted"
    )
    duplicates = _validate_nonneg_int(
        doc["checkpoint_duplicates"], "checkpoint witness checkpoint_duplicates"
    )
    if last_seq != records:
        raise ValueError("checkpoint witness checkpoint_last_seq must equal checkpoint_records")
    if accepted + duplicates != records:
        raise ValueError(
            "checkpoint witness checkpoint_accepted + duplicates must equal checkpoint_records"
        )
    head_hash = _validate_hex64(
        doc["checkpoint_head_hash"], "checkpoint witness checkpoint_head_hash"
    )
    if records == 0 and head_hash != ZERO_HASH:
        raise ValueError("checkpoint witness zero-record head hash must be all zeros")
    if records > 0 and head_hash == ZERO_HASH:
        raise ValueError("checkpoint witness non-empty head hash cannot be all zeros")
    _validate_iso_utc(
        doc["checkpoint_updated_at"], "checkpoint witness checkpoint_updated_at"
    )
    _validate_hex64(doc["receipt_sha256"], "checkpoint witness receipt_sha256")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("checkpoint witness signature_algorithm must be ed25519")
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError("checkpoint witness signature must be a non-empty base64 string")
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError("checkpoint witness signature must be valid base64") from exc
    return doc


def checkpoint_witness_receipt_sha256(doc: dict[str, Any]) -> str:
    """见证回执摘要：除 receipt_sha256 与 signature 外规范 JSON 的 SHA-256。"""
    validate_checkpoint_witness_receipt(doc)
    body = {
        k: v
        for k, v in doc.items()
        if k not in ("receipt_sha256", "signature")
    }
    return monitor._sha256_doc(body)


def build_checkpoint_witness_receipt(
    checkpoint_doc: dict[str, Any],
    *,
    witness_key: Any,
    witness_key_id: str,
    witness_id: str,
    witness_seq: int,
    witnessed_at: str,
) -> dict[str, Any]:
    """由独立见证 Ed25519 密钥签发接收检查点见证回执。"""
    validate_alert_receiver_checkpoint(checkpoint_doc)
    if (
        not isinstance(witness_id, str)
        or not witness_id
        or len(witness_id) > 256
    ):
        raise ValueError("checkpoint witness witness_id must be a non-empty string")
    _validate_key_id(witness_key_id, "checkpoint witness witness_key_id")
    if (
        not isinstance(witness_seq, int)
        or isinstance(witness_seq, bool)
        or witness_seq < 1
    ):
        raise ValueError("checkpoint witness witness_seq must be a positive integer")
    _validate_iso_utc(witnessed_at, "checkpoint witness witnessed_at")
    doc: dict[str, Any] = {
        "receipt_version": CHECKPOINT_WITNESS_RECEIPT_VERSION,
        "receipt_type": CHECKPOINT_WITNESS_RECEIPT_TYPE,
        "witness_id": witness_id,
        "witness_key_id": witness_key_id,
        "witness_seq": witness_seq,
        "witnessed_at": witnessed_at,
        "receiver_key_id": checkpoint_doc["receiver_key_id"],
        "checkpoint_sha256": checkpoint_doc["checkpoint_sha256"],
        "checkpoint_records": checkpoint_doc["records"],
        "checkpoint_last_seq": checkpoint_doc["last_seq"],
        "checkpoint_accepted": checkpoint_doc["accepted"],
        "checkpoint_duplicates": checkpoint_doc["duplicates"],
        "checkpoint_head_hash": checkpoint_doc["head_hash"],
        "checkpoint_updated_at": checkpoint_doc["updated_at"],
        "signature_algorithm": "ed25519",
    }
    validate_checkpoint_witness_receipt(
        {**doc, "receipt_sha256": "0" * 64, "signature": "AA=="}
    )
    doc["receipt_sha256"] = monitor._sha256_doc(doc)
    signature = witness_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_checkpoint_witness_receipt(doc)


def verify_checkpoint_witness_receipt(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    expected_witness_id: str | None = None,
    expected_receiver_key_id: str | None = None,
) -> dict[str, Any]:
    """离线校验检查点见证回执的摘要、Ed25519 签名、见证身份与接收方 key_id。"""
    validate_checkpoint_witness_receipt(doc)
    errors: list[str] = []
    computed_sha = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k not in ("receipt_sha256", "signature")}
    )
    sha_matches = doc["receipt_sha256"] == computed_sha
    if not sha_matches:
        errors.append("checkpoint witness receipt_sha256 mismatch")
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("checkpoint witness signature invalid")
    except Exception:
        errors.append("checkpoint witness signature invalid")
    key_id_matches = doc["witness_key_id"] == public_key_id
    witness_id_matches = (
        True if expected_witness_id is None else doc["witness_id"] == expected_witness_id
    )
    if not witness_id_matches:
        errors.append(
            f"checkpoint witness_id {doc['witness_id']} does not match expected {expected_witness_id}"
        )
    receiver_key_id_matches = (
        True
        if expected_receiver_key_id is None
        else doc["receiver_key_id"] == expected_receiver_key_id
    )
    if not receiver_key_id_matches:
        errors.append(
            "checkpoint witness receiver_key_id "
            f"{doc['receiver_key_id']} does not match expected {expected_receiver_key_id}"
        )
    if not key_id_matches:
        errors.append("checkpoint witness key id mismatch")
    valid = bool(
        signature_valid
        and key_id_matches
        and sha_matches
        and witness_id_matches
        and receiver_key_id_matches
        and not errors
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "key_id_matches": key_id_matches,
        "receipt_sha256_matches": sha_matches,
        "witness_id_matches": witness_id_matches,
        "receiver_key_id_matches": receiver_key_id_matches,
        "receipt_sha256": doc["receipt_sha256"],
        "computed_receipt_sha256": computed_sha,
        "witness_id": doc["witness_id"],
        "witness_key_id": public_key_id,
        "witness_seq": doc["witness_seq"],
        "witnessed_at": doc["witnessed_at"],
        "receiver_key_id": doc["receiver_key_id"],
        "checkpoint_sha256": doc["checkpoint_sha256"],
        "checkpoint_records": doc["checkpoint_records"],
        "checkpoint_last_seq": doc["checkpoint_last_seq"],
        "checkpoint_accepted": doc["checkpoint_accepted"],
        "checkpoint_duplicates": doc["checkpoint_duplicates"],
        "checkpoint_head_hash": doc["checkpoint_head_hash"],
        "checkpoint_updated_at": doc["checkpoint_updated_at"],
        "errors": errors,
    }


def compare_checkpoint_witness_to_local(
    witness_report: dict[str, Any], checkpoint_report: dict[str, Any]
) -> dict[str, Any]:
    """比较外部见证锚点与本地签名检查点，识别回滚、分叉与本地领先。"""
    pairs = (
        ("records", "records", "checkpoint_records"),
        ("last_seq", "last_seq", "checkpoint_last_seq"),
        ("accepted", "accepted", "checkpoint_accepted"),
        ("duplicates", "duplicates", "checkpoint_duplicates"),
        ("head_hash", "head_hash", "checkpoint_head_hash"),
    )
    local: dict[str, Any] = {}
    anchored: dict[str, Any] = {}
    mismatches: list[str] = []
    for key, local_key, anchored_key in pairs:
        local[key] = checkpoint_report[local_key]
        anchored[key] = witness_report[anchored_key]
        if local[key] != anchored[key]:
            mismatches.append(
                f"{key} mismatch: local {local[key]} != witness-anchored {anchored[key]}"
            )
    exact = not mismatches
    local_records = local["records"]
    anchored_records = anchored["records"]
    rolled_back = local_records < anchored_records
    forked = local_records == anchored_records and not exact
    local_ahead = local_records > anchored_records
    return {
        "exact": exact,
        "rolled_back": rolled_back,
        "forked": forked,
        "local_ahead": local_ahead,
        "local_records": local_records,
        "anchored_records": anchored_records,
        "mismatches": mismatches,
    }


def _witness_http_request(
    method: str,
    witness_url: str,
    *,
    payload: dict[str, Any] | None = None,
    token: str = "",
    timeout: float = 5.0,
) -> tuple[int, Any]:
    """向检查点见证服务发起 HTTP 请求，返回状态码与解析后的 JSON。"""
    endpoint = witness_url.rstrip("/") + CHECKPOINT_WITNESS_PATH
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(endpoint, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", "replace")
            try:
                return response.status, json.loads(raw)
            except json.JSONDecodeError as exc:
                raise CheckpointWitnessError(
                    f"checkpoint witness returned non-JSON response (HTTP {response.status})"
                ) from exc
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", "replace")
        try:
            body: Any = json.loads(raw)
        except json.JSONDecodeError:
            body = {"error": raw[:500]}
        return exc.code, body
    except (urllib.error.URLError, OSError) as exc:
        raise CheckpointWitnessError(
            f"checkpoint witness unreachable at {endpoint}: {exc}"
        ) from exc


def load_checkpoint_witness_set_config(
    path: str | Path,
    *,
    default_token: str = "",
    require_tokens: bool = False,
) -> dict[str, Any]:
    """加载并严格校验多见证集合配置（严格多数法定人数、唯一 witness_id/key/url）。"""
    config_path = Path(path).expanduser()
    try:
        raw = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read witness set config: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in witness set config: {exc.msg}") from exc
    if not isinstance(doc, dict):
        raise ValueError("witness set config must be a JSON object")
    fields = set(doc)
    missing = sorted(WITNESS_SET_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("witness set config " + "; ".join(details))
    if doc["witness_set_version"] != CHECKPOINT_WITNESS_SET_VERSION:
        raise ValueError("unsupported witness_set_version")
    if doc["witness_set_type"] != CHECKPOINT_WITNESS_SET_TYPE:
        raise ValueError("unsupported witness_set_type")
    witnesses = doc["witnesses"]
    if not isinstance(witnesses, list) or len(witnesses) < 2:
        raise ValueError("witness set config requires at least 2 witnesses")
    total = len(witnesses)
    quorum = doc["quorum"]
    if (
        not isinstance(quorum, int)
        or isinstance(quorum, bool)
        or quorum < 1
        or quorum > total
    ):
        raise ValueError("witness set quorum must be an integer between 1 and witness count")
    if quorum * 2 <= total:
        raise ValueError(
            "witness set quorum must be a strict majority of witnesses "
            f"(at least {total // 2 + 1} of {total})"
        )
    specs: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    seen_urls: set[str] = set()
    for index, entry in enumerate(witnesses):
        if not isinstance(entry, dict):
            raise ValueError(f"witness entry #{index + 1} must be a JSON object")
        entry_fields = set(entry)
        entry_missing = sorted(WITNESS_ENTRY_REQUIRED_FIELDS - entry_fields)
        entry_extra = sorted(entry_fields - WITNESS_ENTRY_FIELDS)
        if entry_missing or entry_extra:
            details = []
            if entry_missing:
                details.append("missing fields: " + ", ".join(entry_missing))
            if entry_extra:
                details.append("unexpected fields: " + ", ".join(entry_extra))
            raise ValueError(
                f"witness entry #{index + 1} " + "; ".join(details)
            )
        witness_id = entry["witness_id"]
        if (
            not isinstance(witness_id, str)
            or not witness_id.strip()
            or len(witness_id.strip()) > 256
        ):
            raise ValueError(f"witness entry #{index + 1} witness_id must be a non-empty string")
        witness_id = witness_id.strip()
        url = entry["url"]
        if not isinstance(url, str) or not url.strip():
            raise ValueError(f"witness {witness_id} url must be a non-empty string")
        url = url.strip().rstrip("/")
        if not (url.startswith("http://") or url.startswith("https://")):
            raise ValueError(f"witness {witness_id} url must start with http:// or https://")
        public_key_file = entry["public_key_file"]
        if not isinstance(public_key_file, str) or not public_key_file.strip():
            raise ValueError(f"witness {witness_id} public_key_file must be a non-empty string")
        public_key_path = Path(public_key_file.strip()).expanduser()
        if not public_key_path.is_absolute():
            public_key_path = config_path.parent / public_key_path
        try:
            public_key, witness_key_id = anchor.load_log_public_key(public_key_path)
        except (ValueError, OSError) as exc:
            raise ValueError(
                f"witness {witness_id} public key invalid: {exc}"
            ) from exc
        token_env = entry.get("token_env", "")
        if token_env is None:
            token_env = ""
        if not isinstance(token_env, str) or len(token_env.strip()) > 128:
            raise ValueError(f"witness {witness_id} token_env must be a string")
        token_env = token_env.strip()
        token = os.environ.get(token_env, "") if token_env else default_token
        if require_tokens and token_env and not token:
            raise ValueError(f"witness {witness_id} token_env {token_env} is not set")
        timeout = entry.get("timeout", 5.0)
        if (
            not isinstance(timeout, (int, float))
            or isinstance(timeout, bool)
            or timeout <= 0
        ):
            raise ValueError(f"witness {witness_id} timeout must be positive")
        bootstrap = entry.get("bootstrap", False)
        if not isinstance(bootstrap, bool):
            raise ValueError(f"witness {witness_id} bootstrap must be a boolean")
        if witness_id in seen_ids:
            raise ValueError(f"duplicate witness_id in witness set: {witness_id}")
        if witness_key_id in seen_keys:
            raise ValueError(f"duplicate witness key id in witness set: {witness_key_id}")
        if url in seen_urls:
            raise ValueError(f"duplicate witness url in witness set: {url}")
        seen_ids.add(witness_id)
        seen_keys.add(witness_key_id)
        seen_urls.add(url)
        specs.append(
            {
                "witness_id": witness_id,
                "url": url,
                "public_key": public_key,
                "witness_key_id": witness_key_id,
                "public_key_file": str(public_key_path),
                "token": token,
                "timeout": float(timeout),
                "bootstrap": bootstrap,
            }
        )
    return {
        "config_path": str(config_path),
        "quorum": quorum,
        "witness_total": total,
        "witnesses": specs,
        "config_sha256": monitor._sha256_doc(doc),
    }


def validate_witness_set_policy(doc: Any) -> dict[str, Any]:
    """严格校验多见证集合签名策略结构（不验证签名与配置摘要匹配）。"""
    if not isinstance(doc, dict):
        raise ValueError("witness set policy must be a JSON object")
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("witness set policy " + "; ".join(details))
    if doc["policy_version"] != WITNESS_SET_POLICY_VERSION:
        raise ValueError("unsupported witness set policy_version")
    if doc["policy_type"] != WITNESS_SET_POLICY_TYPE:
        raise ValueError("unsupported witness set policy_type")
    policy_id = doc["policy_id"]
    if (
        not isinstance(policy_id, str)
        or not policy_id
        or policy_id != policy_id.strip()
        or len(policy_id) > 256
    ):
        raise ValueError("witness set policy_id must be a non-empty string without surrounding whitespace")
    sequence = doc["policy_sequence"]
    if (
        not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 1
    ):
        raise ValueError("witness set policy_sequence must be a positive integer")
    _validate_iso_utc(doc["issued_at"], "witness set policy issued_at")
    _validate_hex64(doc["config_sha256"], "witness set policy config_sha256")
    _validate_key_id(doc["signer_key_id"], "witness set policy signer_key_id")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("witness set policy signature_algorithm must be ed25519")
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature:
        raise ValueError("witness set policy signature must be a non-empty base64 string")
    try:
        decoded = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError("witness set policy signature must be valid base64") from exc
    if len(decoded) != 64:
        raise ValueError("witness set policy signature must decode to 64 bytes")
    return doc


def witness_set_policy_sha256(doc: dict[str, Any]) -> str:
    """策略文档规范摘要（包含签名，用于防重放/同序列分叉判断）。"""
    validate_witness_set_policy(doc)
    return monitor._sha256_doc(doc)


def build_witness_set_policy(
    config_path: str | Path,
    policy_id: str,
    policy_sequence: int,
    policy_key: Any,
    policy_key_id: str,
    *,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """验证多见证配置并由策略 Ed25519 私钥签发策略信封。"""
    if (
        not isinstance(policy_id, str)
        or not policy_id.strip()
        or len(policy_id.strip()) > 256
    ):
        raise ValueError("policy_id must be a non-empty string")
    policy_id = policy_id.strip()
    if (
        not isinstance(policy_sequence, int)
        or isinstance(policy_sequence, bool)
        or policy_sequence < 1
    ):
        raise ValueError("policy_sequence must be a positive integer")
    _validate_key_id(policy_key_id, "witness set policy signer_key_id")
    loaded = load_checkpoint_witness_set_config(
        config_path, default_token="", require_tokens=False
    )
    doc: dict[str, Any] = {
        "policy_version": WITNESS_SET_POLICY_VERSION,
        "policy_type": WITNESS_SET_POLICY_TYPE,
        "policy_id": policy_id,
        "policy_sequence": policy_sequence,
        "issued_at": issued_at or anchor.utc_now(),
        "config_sha256": loaded["config_sha256"],
        "signer_key_id": policy_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = policy_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_witness_set_policy(doc)


def verify_witness_set_policy(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    expected_config_sha256: str | None = None,
    expected_policy_id: str | None = None,
    expected_policy_sequence: int | None = None,
) -> dict[str, Any]:
    """离线/启动期校验策略签名、signer_key_id 与配置摘要绑定。"""
    validate_witness_set_policy(doc)
    if expected_config_sha256 is not None:
        _validate_hex64(expected_config_sha256, "expected witness set config_sha256")
    errors: list[str] = []
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("witness set policy signature invalid")
    except Exception:
        errors.append("witness set policy signature invalid")
    signer_key_id_matches = doc["signer_key_id"] == public_key_id
    if not signer_key_id_matches:
        errors.append(
            "witness set policy signer_key_id "
            f"{doc['signer_key_id']} does not match public key {public_key_id}"
        )
    config_sha256_matches: bool | None = None
    if expected_config_sha256 is not None:
        config_sha256_matches = doc["config_sha256"] == expected_config_sha256
        if not config_sha256_matches:
            errors.append(
                "witness set policy config_sha256 does not match witness set config"
            )
    policy_id_matches: bool | None = None
    if expected_policy_id is not None:
        policy_id_matches = doc["policy_id"] == expected_policy_id
        if not policy_id_matches:
            errors.append("witness set policy_id does not match expected policy id")
    policy_sequence_matches: bool | None = None
    if expected_policy_sequence is not None:
        if (
            not isinstance(expected_policy_sequence, int)
            or isinstance(expected_policy_sequence, bool)
            or expected_policy_sequence < 1
        ):
            raise ValueError("expected policy_sequence must be a positive integer")
        policy_sequence_matches = doc["policy_sequence"] == expected_policy_sequence
        if not policy_sequence_matches:
            errors.append(
                "witness set policy_sequence does not match expected sequence"
            )
    valid = bool(
        signature_valid
        and signer_key_id_matches
        and (config_sha256_matches is not False)
        and (policy_id_matches is not False)
        and (policy_sequence_matches is not False)
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "signer_key_id_matches": signer_key_id_matches,
        "config_sha256_matches": config_sha256_matches,
        "policy_id_matches": policy_id_matches,
        "policy_sequence_matches": policy_sequence_matches,
        "policy_id": doc["policy_id"],
        "policy_sequence": doc["policy_sequence"],
        "policy_sha256": witness_set_policy_sha256(doc),
        "config_sha256": doc["config_sha256"],
        "signer_key_id": doc["signer_key_id"],
        "issued_at": doc["issued_at"],
        "errors": errors,
    }


def load_witness_set_policy_file(path: str | Path) -> dict[str, Any]:
    """读取并严格校验策略信封 JSON 文件结构。"""
    policy_path = Path(path).expanduser()
    try:
        raw = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read witness set policy: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in witness set policy: {exc.msg}") from exc
    return validate_witness_set_policy(doc)


def validate_witness_set_policy_trust_config(doc: Any) -> dict[str, Any]:
    """严格校验多见证策略签名密钥信任集结构（不加载公钥）。"""
    if not isinstance(doc, dict):
        raise ValueError("witness set policy trust config must be a JSON object")
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_TRUST_CONFIG_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_TRUST_CONFIG_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("witness set policy trust config " + "; ".join(details))
    if doc["trust_config_version"] != WITNESS_SET_POLICY_TRUST_CONFIG_VERSION:
        raise ValueError("unsupported witness set policy trust_config_version")
    if doc["trust_config_type"] != WITNESS_SET_POLICY_TRUST_CONFIG_TYPE:
        raise ValueError("unsupported witness set policy trust_config_type")
    _validate_key_id(doc["active_key_id"], "witness set policy trust active_key_id")
    keys = doc["keys"]
    if not isinstance(keys, list) or not keys or len(keys) > 64:
        raise ValueError("witness set policy trust config keys must be a non-empty list (max 64)")
    seen_ids: set[str] = set()
    active_ids: list[str] = []
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            raise ValueError(f"witness set policy trust key[{index}] must be a JSON object")
        entry_fields = set(entry)
        missing_key = sorted(WITNESS_SET_POLICY_TRUST_KEY_REQUIRED_FIELDS - entry_fields)
        extra_key = sorted(entry_fields - WITNESS_SET_POLICY_TRUST_KEY_FIELDS)
        if missing_key or extra_key:
            details = []
            if missing_key:
                details.append("missing fields: " + ", ".join(missing_key))
            if extra_key:
                details.append("unexpected fields: " + ", ".join(extra_key))
            raise ValueError(
                f"witness set policy trust key[{index}] " + "; ".join(details)
            )
        key_id = entry["key_id"]
        _validate_key_id(key_id, f"witness set policy trust key[{index}] key_id")
        if key_id in seen_ids:
            raise ValueError(f"duplicate witness set policy trust key_id: {key_id}")
        seen_ids.add(key_id)
        public_key_file = entry["public_key_file"]
        if (
            not isinstance(public_key_file, str)
            or not public_key_file.strip()
            or "\x00" in public_key_file
        ):
            raise ValueError(
                f"witness set policy trust key[{index}] public_key_file must be a non-empty path string"
            )
        status = entry["status"]
        if status not in WITNESS_SET_POLICY_TRUST_KEY_STATUSES:
            raise ValueError(
                f"witness set policy trust key[{index}] status must be one of "
                + ", ".join(sorted(WITNESS_SET_POLICY_TRUST_KEY_STATUSES))
            )
        if status == "active":
            active_ids.append(key_id)
        if status == "revoked":
            if "revoked_at" not in entry:
                raise ValueError(
                    f"revoked witness set policy trust key[{index}] requires revoked_at"
                )
            _validate_iso_utc(
                entry["revoked_at"], f"witness set policy trust key[{index}] revoked_at"
            )
            if "revocation_reason" in entry:
                reason = entry["revocation_reason"]
                if (
                    not isinstance(reason, str)
                    or not reason.strip()
                    or reason != reason.strip()
                    or len(reason) > 256
                ):
                    raise ValueError(
                        f"witness set policy trust key[{index}] revocation_reason "
                        "must be a non-empty string without surrounding whitespace (max 256)"
                    )
        elif "revoked_at" in entry or "revocation_reason" in entry:
            raise ValueError(
                f"non-revoked witness set policy trust key[{index}] must not include revoked_at/revocation_reason"
            )
    if len(active_ids) != 1:
        raise ValueError(
            "witness set policy trust config must contain exactly one active key"
        )
    if active_ids[0] != doc["active_key_id"]:
        raise ValueError(
            "witness set policy trust active_key_id does not match the active key entry"
        )
    return doc


def load_witness_set_policy_trust_config(path: str | Path) -> dict[str, Any]:
    """读取策略签名密钥信任集，加载公钥并校验 key_id 与状态计数。"""
    trust_path = Path(path).expanduser()
    try:
        raw = trust_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read witness set policy trust config: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON in witness set policy trust config: {exc.msg}"
        ) from exc
    validate_witness_set_policy_trust_config(doc)
    loaded_keys: dict[str, dict[str, Any]] = {}
    for entry in doc["keys"]:
        key_file = Path(entry["public_key_file"]).expanduser()
        if not key_file.is_absolute():
            key_file = trust_path.parent / key_file
        try:
            public_key, public_key_id = anchor.load_log_public_key(
                str(key_file)
            )
        except ValueError as exc:
            raise ValueError(
                f"witness set policy trust key {entry['key_id']} public key invalid: {exc}"
            ) from exc
        if public_key_id != entry["key_id"]:
            raise ValueError(
                f"witness set policy trust key {entry['key_id']} public key id mismatch: {public_key_id}"
            )
        loaded_keys[entry["key_id"]] = {
            "key_id": entry["key_id"],
            "public_key": public_key,
            "public_key_id": public_key_id,
            "public_key_file": str(key_file),
            "status": entry["status"],
            "revoked_at": entry.get("revoked_at"),
            "revocation_reason": entry.get("revocation_reason"),
        }
    statuses = [entry["status"] for entry in loaded_keys.values()]
    return {
        "config_path": str(trust_path),
        "config_sha256": monitor._sha256_doc(doc),
        "active_key_id": doc["active_key_id"],
        "keys": loaded_keys,
        "trusted_key_count": len(loaded_keys),
        "active_key_count": statuses.count("active"),
        "previous_key_count": statuses.count("previous_public_only"),
        "revoked_key_count": statuses.count("revoked"),
    }


def verify_witness_set_policy_against_trust(
    doc: dict[str, Any],
    trust: dict[str, Any],
    *,
    expected_config_sha256: str | None = None,
    expected_policy_id: str | None = None,
    expected_policy_sequence: int | None = None,
    require_active: bool = False,
) -> dict[str, Any]:
    """按策略签名密钥信任集验签：unknown/revoked 失败，previous 仅离线且可要求 active。"""
    validate_witness_set_policy(doc)
    if not isinstance(trust, dict) or not isinstance(trust.get("keys"), dict):
        raise ValueError("witness set policy trust config must be loaded trust config")
    signer_key_id = doc["signer_key_id"]
    entry = trust["keys"].get(signer_key_id)
    if entry is None:
        errors: list[str] = []
        config_sha256_matches: bool | None = None
        if expected_config_sha256 is not None:
            _validate_hex64(expected_config_sha256, "expected witness set config_sha256")
            config_sha256_matches = doc["config_sha256"] == expected_config_sha256
            if not config_sha256_matches:
                errors.append(
                    "witness set policy config_sha256 does not match witness set config"
                )
        policy_id_matches: bool | None = None
        if expected_policy_id is not None:
            policy_id_matches = doc["policy_id"] == expected_policy_id
            if not policy_id_matches:
                errors.append("witness set policy_id does not match expected policy id")
        policy_sequence_matches: bool | None = None
        if expected_policy_sequence is not None:
            if (
                not isinstance(expected_policy_sequence, int)
                or isinstance(expected_policy_sequence, bool)
                or expected_policy_sequence < 1
            ):
                raise ValueError("expected policy_sequence must be a positive integer")
            policy_sequence_matches = (
                doc["policy_sequence"] == expected_policy_sequence
            )
            if not policy_sequence_matches:
                errors.append(
                    "witness set policy_sequence does not match expected sequence"
                )
        errors.insert(0, f"witness set policy signer is not trusted: {signer_key_id}")
        return {
            "valid": False,
            "signature_valid": False,
            "signer_key_id_matches": False,
            "config_sha256_matches": config_sha256_matches,
            "policy_id_matches": policy_id_matches,
            "policy_sequence_matches": policy_sequence_matches,
            "policy_id": doc["policy_id"],
            "policy_sequence": doc["policy_sequence"],
            "policy_sha256": witness_set_policy_sha256(doc),
            "config_sha256": doc["config_sha256"],
            "signer_key_id": signer_key_id,
            "issued_at": doc["issued_at"],
            "errors": errors,
            "trust_config_sha256": trust.get("config_sha256"),
            "active_key_id": trust.get("active_key_id"),
            "signer_status": "untrusted",
            "signer_trusted": False,
            "signer_active": False,
            "signer_revoked": False,
        }
    base = verify_witness_set_policy(
        doc,
        entry["public_key"],
        entry["public_key_id"],
        expected_config_sha256=expected_config_sha256,
        expected_policy_id=expected_policy_id,
        expected_policy_sequence=expected_policy_sequence,
    )
    status = entry["status"]
    errors = list(base["errors"])
    signer_trusted = status in ("active", "previous_public_only")
    signer_active = status == "active"
    signer_revoked = status == "revoked"
    if signer_revoked:
        reason = entry.get("revocation_reason")
        detail = f"witness set policy signer revoked: {signer_key_id}"
        if reason:
            detail += f" ({reason})"
        errors.append(detail)
    elif not signer_active and require_active:
        errors.append(
            "witness set policy signer is not active: "
            f"{signer_key_id} (status {status})"
        )
    valid = bool(
        base["valid"]
        and signer_trusted
        and not signer_revoked
        and (not require_active or signer_active)
    )
    report = dict(base)
    report.update(
        {
            "valid": valid,
            "errors": errors,
            "trust_config_sha256": trust.get("config_sha256"),
            "active_key_id": trust.get("active_key_id"),
            "signer_status": status,
            "signer_trusted": signer_trusted,
            "signer_active": signer_active,
            "signer_revoked": signer_revoked,
        }
    )
    return report


def validate_witness_set_policy_trust_bundle(doc: Any) -> dict[str, Any]:
    """严格校验策略签名密钥信任集离线签名信封结构（不验证签名）。"""
    if not isinstance(doc, dict):
        raise ValueError("witness set policy trust bundle must be a JSON object")
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_TRUST_BUNDLE_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_TRUST_BUNDLE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("witness set policy trust bundle " + "; ".join(details))
    if doc["bundle_version"] != WITNESS_SET_POLICY_TRUST_BUNDLE_VERSION:
        raise ValueError("unsupported witness set policy trust bundle_version")
    if doc["bundle_type"] != WITNESS_SET_POLICY_TRUST_BUNDLE_TYPE:
        raise ValueError("unsupported witness set policy trust bundle_type")
    bundle_id = doc["bundle_id"]
    if (
        not isinstance(bundle_id, str)
        or not bundle_id
        or bundle_id != bundle_id.strip()
        or len(bundle_id) > 256
    ):
        raise ValueError(
            "witness set policy trust bundle_id must be a non-empty string without surrounding whitespace"
        )
    sequence = doc["bundle_sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise ValueError(
            "witness set policy trust bundle_sequence must be a positive integer"
        )
    _validate_iso_utc(doc["issued_at"], "witness set policy trust bundle issued_at")
    _validate_hex64(
        doc["trust_config_sha256"], "witness set policy trust bundle trust_config_sha256"
    )
    _validate_key_id(
        doc["signer_key_id"], "witness set policy trust bundle signer_key_id"
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "witness set policy trust bundle signature_algorithm must be ed25519"
        )
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature:
        raise ValueError(
            "witness set policy trust bundle signature must be a non-empty base64 string"
        )
    try:
        decoded = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError(
            "witness set policy trust bundle signature must be valid base64"
        ) from exc
    if len(decoded) != 64:
        raise ValueError(
            "witness set policy trust bundle signature must decode to 64 bytes"
        )
    return doc


def witness_set_policy_trust_bundle_sha256(doc: dict[str, Any]) -> str:
    """信任集离线签名信封规范摘要（包含签名，用于防重放/同序列分叉判断）。"""
    validate_witness_set_policy_trust_bundle(doc)
    return monitor._sha256_doc(doc)


def build_witness_set_policy_trust_bundle(
    trust_config_path: str | Path,
    bundle_id: str,
    bundle_sequence: int,
    bundle_key: Any,
    bundle_key_id: str,
    *,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """校验信任集并由独立 Ed25519 私钥签发信任集离线签名信封。"""
    if (
        not isinstance(bundle_id, str)
        or not bundle_id.strip()
        or len(bundle_id.strip()) > 256
    ):
        raise ValueError("bundle_id must be a non-empty string")
    bundle_id = bundle_id.strip()
    if (
        not isinstance(bundle_sequence, int)
        or isinstance(bundle_sequence, bool)
        or bundle_sequence < 1
    ):
        raise ValueError("bundle_sequence must be a positive integer")
    _validate_key_id(bundle_key_id, "witness set policy trust bundle signer_key_id")
    loaded = load_witness_set_policy_trust_config(trust_config_path)
    doc: dict[str, Any] = {
        "bundle_version": WITNESS_SET_POLICY_TRUST_BUNDLE_VERSION,
        "bundle_type": WITNESS_SET_POLICY_TRUST_BUNDLE_TYPE,
        "bundle_id": bundle_id,
        "bundle_sequence": bundle_sequence,
        "issued_at": issued_at or anchor.utc_now(),
        "trust_config_sha256": loaded["config_sha256"],
        "signer_key_id": bundle_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = bundle_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_witness_set_policy_trust_bundle(doc)


def verify_witness_set_policy_trust_bundle(
    doc: dict[str, Any],
    public_key: Any,
    public_key_id: str,
    *,
    expected_trust_config_sha256: str | None = None,
    expected_bundle_id: str | None = None,
    expected_bundle_sequence: int | None = None,
) -> dict[str, Any]:
    """校验信任集离线签名信封签名、signer_key_id、信任集摘要与期望 ID/序列。"""
    validate_witness_set_policy_trust_bundle(doc)
    if expected_trust_config_sha256 is not None:
        _validate_hex64(
            expected_trust_config_sha256,
            "expected witness set policy trust_config_sha256",
        )
    if expected_bundle_sequence is not None and (
        not isinstance(expected_bundle_sequence, int)
        or isinstance(expected_bundle_sequence, bool)
        or expected_bundle_sequence < 1
    ):
        raise ValueError("expected bundle_sequence must be a positive integer")
    errors: list[str] = []
    signature_valid = False
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(doc["signature"], validate=True)
        payload = anchor._canonical_json(
            {k: v for k, v in doc.items() if k != "signature"}
        ).encode("utf-8")
        public_key.verify(signature, payload)
        signature_valid = True
    except (InvalidSignature, ValueError, TypeError):
        errors.append("witness set policy trust bundle signature invalid")
    except Exception:
        errors.append("witness set policy trust bundle signature invalid")
    signer_key_id_matches = doc["signer_key_id"] == public_key_id
    if not signer_key_id_matches:
        errors.append(
            "witness set policy trust bundle signer_key_id "
            f"{doc['signer_key_id']} does not match public key {public_key_id}"
        )
    trust_config_sha256_matches: bool | None = None
    if expected_trust_config_sha256 is not None:
        trust_config_sha256_matches = (
            doc["trust_config_sha256"] == expected_trust_config_sha256
        )
        if not trust_config_sha256_matches:
            errors.append(
                "witness set policy trust bundle trust_config_sha256 does not match trust config"
            )
    bundle_id_matches: bool | None = None
    if expected_bundle_id is not None:
        bundle_id_matches = doc["bundle_id"] == expected_bundle_id
        if not bundle_id_matches:
            errors.append(
                "witness set policy trust bundle_id does not match expected bundle id"
            )
    bundle_sequence_matches: bool | None = None
    if expected_bundle_sequence is not None:
        bundle_sequence_matches = doc["bundle_sequence"] == expected_bundle_sequence
        if not bundle_sequence_matches:
            errors.append(
                "witness set policy trust bundle_sequence does not match expected sequence"
            )
    valid = bool(
        signature_valid
        and signer_key_id_matches
        and (trust_config_sha256_matches is not False)
        and (bundle_id_matches is not False)
        and (bundle_sequence_matches is not False)
    )
    return {
        "valid": valid,
        "signature_valid": signature_valid,
        "signer_key_id_matches": signer_key_id_matches,
        "trust_config_sha256_matches": trust_config_sha256_matches,
        "bundle_id_matches": bundle_id_matches,
        "bundle_sequence_matches": bundle_sequence_matches,
        "bundle_id": doc["bundle_id"],
        "bundle_sequence": doc["bundle_sequence"],
        "bundle_sha256": witness_set_policy_trust_bundle_sha256(doc),
        "trust_config_sha256": doc["trust_config_sha256"],
        "signer_key_id": doc["signer_key_id"],
        "issued_at": doc["issued_at"],
        "errors": errors,
        "trust_mode": "single_key",
        "signer_trust_config_sha256": None,
        "active_key_id": doc["signer_key_id"],
        "signer_status": "active",
        "signer_trusted": True,
        "signer_active": True,
        "signer_revoked": False,
    }


def load_witness_set_policy_trust_bundle_file(path: str | Path) -> dict[str, Any]:
    """读取并严格校验信任集离线签名信封 JSON 文件结构。"""
    bundle_path = Path(path).expanduser()
    try:
        raw = bundle_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            f"failed to read witness set policy trust bundle: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON in witness set policy trust bundle: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle(doc)


def validate_witness_set_policy_trust_bundle_trust_config(doc: Any) -> dict[str, Any]:
    """严格校验信任集信封签名密钥信任根结构（不加载公钥）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust config must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust config " + "; ".join(details)
        )
    if (
        doc["trust_config_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust_config_version"
        )
    if doc["trust_config_type"] != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_TYPE:
        raise ValueError(
            "unsupported witness set policy trust bundle trust_config_type"
        )
    _validate_key_id(
        doc["active_key_id"],
        "witness set policy trust bundle trust active_key_id",
    )
    keys = doc["keys"]
    if not isinstance(keys, list) or not keys or len(keys) > 64:
        raise ValueError(
            "witness set policy trust bundle trust config keys must be a "
            "non-empty list (max 64)"
        )
    seen_ids: set[str] = set()
    active_ids: list[str] = []
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            raise ValueError(
                f"witness set policy trust bundle trust key[{index}] "
                "must be a JSON object"
            )
        entry_fields = set(entry)
        missing_key = sorted(
            WITNESS_SET_POLICY_TRUST_KEY_REQUIRED_FIELDS - entry_fields
        )
        extra_key = sorted(entry_fields - WITNESS_SET_POLICY_TRUST_KEY_FIELDS)
        if missing_key or extra_key:
            details = []
            if missing_key:
                details.append("missing fields: " + ", ".join(missing_key))
            if extra_key:
                details.append("unexpected fields: " + ", ".join(extra_key))
            raise ValueError(
                f"witness set policy trust bundle trust key[{index}] "
                + "; ".join(details)
            )
        key_id = entry["key_id"]
        _validate_key_id(
            key_id,
            f"witness set policy trust bundle trust key[{index}] key_id",
        )
        if key_id in seen_ids:
            raise ValueError(
                f"duplicate witness set policy trust bundle trust key_id: {key_id}"
            )
        seen_ids.add(key_id)
        public_key_file = entry["public_key_file"]
        if (
            not isinstance(public_key_file, str)
            or not public_key_file.strip()
            or "\x00" in public_key_file
        ):
            raise ValueError(
                f"witness set policy trust bundle trust key[{index}] "
                "public_key_file must be a non-empty path string"
            )
        status = entry["status"]
        if status not in WITNESS_SET_POLICY_TRUST_KEY_STATUSES:
            raise ValueError(
                f"witness set policy trust bundle trust key[{index}] status "
                "must be one of "
                + ", ".join(sorted(WITNESS_SET_POLICY_TRUST_KEY_STATUSES))
            )
        if status == "active":
            active_ids.append(key_id)
        if status == "revoked":
            if "revoked_at" not in entry:
                raise ValueError(
                    f"revoked witness set policy trust bundle trust key[{index}] "
                    "requires revoked_at"
                )
            _validate_iso_utc(
                entry["revoked_at"],
                f"witness set policy trust bundle trust key[{index}] revoked_at",
            )
            if "revocation_reason" in entry:
                reason = entry["revocation_reason"]
                if (
                    not isinstance(reason, str)
                    or not reason.strip()
                    or reason != reason.strip()
                    or len(reason) > 256
                ):
                    raise ValueError(
                        f"witness set policy trust bundle trust key[{index}] "
                        "revocation_reason must be a non-empty string without "
                        "surrounding whitespace (max 256)"
                    )
        elif "revoked_at" in entry or "revocation_reason" in entry:
            raise ValueError(
                f"non-revoked witness set policy trust bundle trust key[{index}] "
                "must not include revoked_at/revocation_reason"
            )
    if len(active_ids) != 1:
        raise ValueError(
            "witness set policy trust bundle trust config must contain exactly "
            "one active key"
        )
    if active_ids[0] != doc["active_key_id"]:
        raise ValueError(
            "witness set policy trust bundle trust active_key_id does not "
            "match the active key entry"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_config(
    path: str | Path,
) -> dict[str, Any]:
    """读取信封签名密钥信任根，加载公钥并校验 key_id 与状态计数。"""
    trust_path = Path(path).expanduser()
    try:
        raw = trust_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            f"failed to read witness set policy trust bundle trust config: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust config: "
            f"{exc.msg}"
        ) from exc
    validate_witness_set_policy_trust_bundle_trust_config(doc)
    loaded_keys: dict[str, dict[str, Any]] = {}
    for entry in doc["keys"]:
        key_file = Path(entry["public_key_file"]).expanduser()
        if not key_file.is_absolute():
            key_file = trust_path.parent / key_file
        try:
            public_key, public_key_id = anchor.load_log_public_key(str(key_file))
        except ValueError as exc:
            raise ValueError(
                "witness set policy trust bundle trust key "
                f"{entry['key_id']} public key invalid: {exc}"
            ) from exc
        if public_key_id != entry["key_id"]:
            raise ValueError(
                "witness set policy trust bundle trust key "
                f"{entry['key_id']} public key id mismatch: {public_key_id}"
            )
        loaded_keys[entry["key_id"]] = {
            "key_id": entry["key_id"],
            "public_key": public_key,
            "public_key_id": public_key_id,
            "public_key_file": str(key_file),
            "status": entry["status"],
            "revoked_at": entry.get("revoked_at"),
            "revocation_reason": entry.get("revocation_reason"),
        }
    statuses = [entry["status"] for entry in loaded_keys.values()]
    return {
        "config_path": str(trust_path),
        "config_sha256": monitor._sha256_doc(doc),
        "active_key_id": doc["active_key_id"],
        "keys": loaded_keys,
        "trusted_key_count": len(loaded_keys),
        "active_key_count": statuses.count("active"),
        "previous_key_count": statuses.count("previous_public_only"),
        "revoked_key_count": statuses.count("revoked"),
    }


def verify_witness_set_policy_trust_bundle_against_trust(
    doc: dict[str, Any],
    trust: dict[str, Any],
    *,
    expected_trust_config_sha256: str | None = None,
    expected_bundle_id: str | None = None,
    expected_bundle_sequence: int | None = None,
    require_active: bool = False,
) -> dict[str, Any]:
    """按信封签名密钥信任根验签：unknown/revoked 失败，previous 可要求 active。"""
    validate_witness_set_policy_trust_bundle(doc)
    if not isinstance(trust, dict) or not isinstance(trust.get("keys"), dict):
        raise ValueError(
            "witness set policy trust bundle trust config must be loaded trust config"
        )
    signer_key_id = doc["signer_key_id"]
    entry = trust["keys"].get(signer_key_id)
    if entry is None:
        errors: list[str] = []
        trust_config_sha256_matches: bool | None = None
        if expected_trust_config_sha256 is not None:
            _validate_hex64(
                expected_trust_config_sha256,
                "expected witness set policy trust bundle trust_config_sha256",
            )
            trust_config_sha256_matches = (
                doc["trust_config_sha256"] == expected_trust_config_sha256
            )
            if not trust_config_sha256_matches:
                errors.append(
                    "witness set policy trust bundle trust_config_sha256 does "
                    "not match trust config"
                )
        bundle_id_matches: bool | None = None
        if expected_bundle_id is not None:
            bundle_id_matches = doc["bundle_id"] == expected_bundle_id
            if not bundle_id_matches:
                errors.append(
                    "witness set policy trust bundle_id does not match expected "
                    "bundle id"
                )
        bundle_sequence_matches: bool | None = None
        if expected_bundle_sequence is not None:
            if (
                not isinstance(expected_bundle_sequence, int)
                or isinstance(expected_bundle_sequence, bool)
                or expected_bundle_sequence < 1
            ):
                raise ValueError("expected bundle_sequence must be a positive integer")
            bundle_sequence_matches = (
                doc["bundle_sequence"] == expected_bundle_sequence
            )
            if not bundle_sequence_matches:
                errors.append(
                    "witness set policy trust bundle_sequence does not match "
                    "expected sequence"
                )
        errors.insert(
            0,
            "witness set policy trust bundle signer is not trusted: "
            f"{signer_key_id}",
        )
        return {
            "valid": False,
            "signature_valid": False,
            "signer_key_id_matches": False,
            "trust_config_sha256_matches": trust_config_sha256_matches,
            "bundle_id_matches": bundle_id_matches,
            "bundle_sequence_matches": bundle_sequence_matches,
            "bundle_id": doc["bundle_id"],
            "bundle_sequence": doc["bundle_sequence"],
            "bundle_sha256": witness_set_policy_trust_bundle_sha256(doc),
            "trust_config_sha256": doc["trust_config_sha256"],
            "signer_key_id": signer_key_id,
            "issued_at": doc["issued_at"],
            "errors": errors,
            "trust_mode": "trust_config",
            "signer_trust_config_sha256": trust.get("config_sha256"),
            "active_key_id": trust.get("active_key_id"),
            "signer_status": "untrusted",
            "signer_trusted": False,
            "signer_active": False,
            "signer_revoked": False,
        }
    base = verify_witness_set_policy_trust_bundle(
        doc,
        entry["public_key"],
        entry["public_key_id"],
        expected_trust_config_sha256=expected_trust_config_sha256,
        expected_bundle_id=expected_bundle_id,
        expected_bundle_sequence=expected_bundle_sequence,
    )
    status = entry["status"]
    errors = list(base["errors"])
    signer_trusted = status in ("active", "previous_public_only")
    signer_active = status == "active"
    signer_revoked = status == "revoked"
    if signer_revoked:
        reason = entry.get("revocation_reason")
        detail = f"witness set policy trust bundle signer revoked: {signer_key_id}"
        if reason:
            detail += f" ({reason})"
        errors.append(detail)
    elif not signer_active and require_active:
        errors.append(
            "witness set policy trust bundle signer is not active: "
            f"{signer_key_id} (status {status})"
        )
    valid = bool(
        base["valid"]
        and signer_trusted
        and not signer_revoked
        and (not require_active or signer_active)
    )
    report = dict(base)
    report.update(
        {
            "valid": valid,
            "errors": errors,
            "trust_mode": "trust_config",
            "signer_trust_config_sha256": trust.get("config_sha256"),
            "active_key_id": trust.get("active_key_id"),
            "signer_status": status,
            "signer_trusted": signer_trusted,
            "signer_active": signer_active,
            "signer_revoked": signer_revoked,
        }
    )
    return report


def validate_witness_set_policy_trust_bundle_trust_config_signature(
    doc: Any,
) -> dict[str, Any]:
    """严格校验信任根文件离线签名文档结构（不验签）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust config signature must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_FIELDS - fields
    )
    extra = sorted(
        fields - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust config signature "
            + "; ".join(details)
        )
    if (
        doc["signature_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust config "
            "signature_version"
        )
    if (
        doc["signature_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust config signature_type"
        )
    _validate_hex64(
        doc["trust_config_sha256"],
        "witness set policy trust bundle trust config signature "
        "trust_config_sha256",
    )
    _validate_key_id(
        doc["signer_key_id"],
        "witness set policy trust bundle trust config signature signer_key_id",
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "witness set policy trust bundle trust config signature "
            "signature_algorithm must be ed25519"
        )
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError(
            "witness set policy trust bundle trust config signature signature "
            "must be a non-empty base64 string"
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError(
            "witness set policy trust bundle trust config signature signature "
            "must be valid base64"
        ) from exc
    if len(raw) != 64:
        raise ValueError(
            "witness set policy trust bundle trust config signature signature "
            "must decode to 64 bytes"
        )
    return doc


def witness_set_policy_trust_bundle_trust_config_signature_sha256(
    doc: dict[str, Any],
) -> str:
    """信任根离线签名文档规范摘要（包含签名）。"""
    validate_witness_set_policy_trust_bundle_trust_config_signature(doc)
    return monitor._sha256_doc(doc)


def build_witness_set_policy_trust_bundle_trust_config_signature(
    trust_config_path: str | Path,
    root_key: Any,
    root_key_id: str,
) -> dict[str, Any]:
    """校验信任根文件并由独立钉扎根密钥签发离线签名文档。"""
    _validate_key_id(
        root_key_id,
        "witness set policy trust bundle trust config signature signer_key_id",
    )
    loaded = load_witness_set_policy_trust_bundle_trust_config(trust_config_path)
    doc: dict[str, Any] = {
        "signature_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_VERSION
        ),
        "signature_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_CONFIG_SIGNATURE_TYPE
        ),
        "trust_config_sha256": loaded["config_sha256"],
        "signer_key_id": root_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = root_key.sign(anchor._canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return validate_witness_set_policy_trust_bundle_trust_config_signature(doc)


def load_witness_set_policy_trust_bundle_trust_config_signature(
    path: str | Path,
) -> dict[str, Any]:
    """读取并校验信任根离线签名文档。"""
    signature_path = Path(path).expanduser()
    try:
        raw = signature_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust config "
            f"signature: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust config "
            f"signature: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_config_signature(doc)


def load_witness_set_policy_trust_bundle_trust_root_public_keys(
    paths: list[str | Path],
) -> dict[str, Any]:
    """加载钉扎的信任根 Ed25519 公钥集合（兼容模式：全部视为 active 根钥）。"""
    if not isinstance(paths, (list, tuple)) or not paths or len(paths) > 64:
        raise ValueError(
            "witness set policy trust bundle trust root public keys must be a "
            "non-empty list (max 64)"
        )
    loaded: dict[str, dict[str, Any]] = {}
    for item in paths:
        path_text = str(item).strip()
        if not path_text:
            raise ValueError(
                "witness set policy trust bundle trust root public key path "
                "must be non-empty"
            )
        key_file = Path(path_text).expanduser()
        try:
            public_key, public_key_id = anchor.load_log_public_key(str(key_file))
        except ValueError as exc:
            raise ValueError(
                "witness set policy trust bundle trust root public key "
                f"{path_text} invalid: {exc}"
            ) from exc
        if public_key_id in loaded:
            raise ValueError(
                "duplicate witness set policy trust bundle trust root public "
                f"key id: {public_key_id}"
            )
        loaded[public_key_id] = {
            "key_id": public_key_id,
            "public_key": public_key,
            "public_key_id": public_key_id,
            "public_key_file": str(key_file),
            "status": "active",
            "revoked_at": None,
            "revocation_reason": None,
        }
    return {
        "mode": "public_keys",
        "config_path": None,
        "config_sha256": None,
        "active_key_id": None,
        "keys": loaded,
        "key_ids": sorted(loaded),
        "key_count": len(loaded),
        "trusted_key_count": len(loaded),
        "active_key_count": len(loaded),
        "previous_key_count": 0,
        "revoked_key_count": 0,
    }


def validate_witness_set_policy_trust_bundle_trust_root_config(
    doc: Any,
) -> dict[str, Any]:
    """严格校验信任根签名钉扎配置（active / previous_public_only / revoked）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config must be a JSON object"
        )
    fields = set(doc)
    allowed_fields = (
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_FIELDS
        | WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_CHAIN_FIELDS
    )
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_FIELDS - fields
    )
    extra = sorted(fields - allowed_fields)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config " + "; ".join(details)
        )
    chain_present = (
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_CHAIN_FIELDS & fields
    )
    if chain_present and chain_present != (
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_CHAIN_FIELDS
    ):
        missing_chain = sorted(
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_CHAIN_FIELDS
            - chain_present
        )
        raise ValueError(
            "witness set policy trust bundle trust root config chain fields must "
            "be provided together: missing " + ", ".join(missing_chain)
        )
    if (
        doc["root_config_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "root_config_version"
        )
    if (
        doc["root_config_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "root_config_type"
        )
    if chain_present:
        sequence = doc["root_config_sequence"]
        if (
            not isinstance(sequence, int)
            or isinstance(sequence, bool)
            or sequence < 1
        ):
            raise ValueError(
                "witness set policy trust bundle trust root config "
                "root_config_sequence must be a positive integer"
            )
        previous_sha = doc["previous_root_config_sha256"]
        if sequence == 1:
            if previous_sha is not None:
                raise ValueError(
                    "witness set policy trust bundle trust root config sequence 1 "
                    "requires previous_root_config_sha256 to be null"
                )
        else:
            _validate_hex64(
                previous_sha,
                "witness set policy trust bundle trust root config "
                "previous_root_config_sha256",
            )
    _validate_key_id(
        doc["active_key_id"],
        "witness set policy trust bundle trust root config active_key_id",
    )
    keys = doc["keys"]
    if not isinstance(keys, list) or not keys or len(keys) > 64:
        raise ValueError(
            "witness set policy trust bundle trust root config keys must be a "
            "non-empty list (max 64)"
        )
    seen_ids: set[str] = set()
    active_ids: list[str] = []
    for index, entry in enumerate(keys):
        if not isinstance(entry, dict):
            raise ValueError(
                f"witness set policy trust bundle trust root key[{index}] "
                "must be a JSON object"
            )
        entry_fields = set(entry)
        missing_key = sorted(
            WITNESS_SET_POLICY_TRUST_KEY_REQUIRED_FIELDS - entry_fields
        )
        extra_key = sorted(entry_fields - WITNESS_SET_POLICY_TRUST_KEY_FIELDS)
        if missing_key or extra_key:
            details = []
            if missing_key:
                details.append("missing fields: " + ", ".join(missing_key))
            if extra_key:
                details.append("unexpected fields: " + ", ".join(extra_key))
            raise ValueError(
                f"witness set policy trust bundle trust root key[{index}] "
                + "; ".join(details)
            )
        key_id = entry["key_id"]
        _validate_key_id(
            key_id,
            f"witness set policy trust bundle trust root key[{index}] key_id",
        )
        if key_id in seen_ids:
            raise ValueError(
                "duplicate witness set policy trust bundle trust root key_id: "
                f"{key_id}"
            )
        seen_ids.add(key_id)
        public_key_file = entry["public_key_file"]
        if (
            not isinstance(public_key_file, str)
            or not public_key_file.strip()
            or "\x00" in public_key_file
        ):
            raise ValueError(
                f"witness set policy trust bundle trust root key[{index}] "
                "public_key_file must be a non-empty path string"
            )
        status = entry["status"]
        if status not in WITNESS_SET_POLICY_TRUST_KEY_STATUSES:
            raise ValueError(
                f"witness set policy trust bundle trust root key[{index}] status "
                "must be one of "
                + ", ".join(sorted(WITNESS_SET_POLICY_TRUST_KEY_STATUSES))
            )
        if status == "active":
            active_ids.append(key_id)
        if status == "revoked":
            if "revoked_at" not in entry:
                raise ValueError(
                    f"revoked witness set policy trust bundle trust root key[{index}] "
                    "requires revoked_at"
                )
            _validate_iso_utc(
                entry["revoked_at"],
                f"witness set policy trust bundle trust root key[{index}] revoked_at",
            )
            if "revocation_reason" in entry:
                reason = entry["revocation_reason"]
                if (
                    not isinstance(reason, str)
                    or not reason.strip()
                    or reason != reason.strip()
                    or len(reason) > 256
                ):
                    raise ValueError(
                        f"witness set policy trust bundle trust root key[{index}] "
                        "revocation_reason must be a non-empty string without "
                        "surrounding whitespace (max 256)"
                    )
        elif "revoked_at" in entry or "revocation_reason" in entry:
            raise ValueError(
                f"non-revoked witness set policy trust bundle trust root key[{index}] "
                "must not include revoked_at/revocation_reason"
            )
    if len(active_ids) != 1:
        raise ValueError(
            "witness set policy trust bundle trust root config must contain "
            "exactly one active key"
        )
    if active_ids[0] != doc["active_key_id"]:
        raise ValueError(
            "witness set policy trust bundle trust root config active_key_id "
            "does not match the active key entry"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config(
    path: str | Path,
) -> dict[str, Any]:
    """读取信任根签名钉扎配置，加载公钥并校验 key_id 与状态计数。"""
    root_path = Path(path).expanduser()
    try:
        raw = root_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            f"failed to read witness set policy trust bundle trust root config: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config: "
            f"{exc.msg}"
        ) from exc
    validate_witness_set_policy_trust_bundle_trust_root_config(doc)
    loaded_keys: dict[str, dict[str, Any]] = {}
    for entry in doc["keys"]:
        key_file = Path(entry["public_key_file"]).expanduser()
        if not key_file.is_absolute():
            key_file = root_path.parent / key_file
        try:
            public_key, public_key_id = anchor.load_log_public_key(str(key_file))
        except ValueError as exc:
            raise ValueError(
                "witness set policy trust bundle trust root key "
                f"{entry['key_id']} public key invalid: {exc}"
            ) from exc
        if public_key_id != entry["key_id"]:
            raise ValueError(
                "witness set policy trust bundle trust root key "
                f"{entry['key_id']} public key id mismatch: {public_key_id}"
            )
        loaded_keys[entry["key_id"]] = {
            "key_id": entry["key_id"],
            "public_key": public_key,
            "public_key_id": public_key_id,
            "public_key_file": str(key_file),
            "status": entry["status"],
            "revoked_at": entry.get("revoked_at"),
            "revocation_reason": entry.get("revocation_reason"),
        }
    statuses = [entry["status"] for entry in loaded_keys.values()]
    chained = "root_config_sequence" in doc
    return {
        "mode": "root_config",
        "config_path": str(root_path),
        "config_sha256": monitor._sha256_doc(doc),
        "active_key_id": doc["active_key_id"],
        "keys": loaded_keys,
        "key_ids": sorted(loaded_keys),
        "key_count": len(loaded_keys),
        "trusted_key_count": len(loaded_keys),
        "active_key_count": statuses.count("active"),
        "previous_key_count": statuses.count("previous_public_only"),
        "revoked_key_count": statuses.count("revoked"),
        "chained": chained,
        "config_sequence": doc.get("root_config_sequence", 0),
        "previous_config_sha256": doc.get("previous_root_config_sha256"),
    }


def validate_witness_set_policy_trust_bundle_trust_root_config_state(
    doc: Any,
) -> dict[str, Any]:
    """严格校验根策略配置防回滚状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_FIELDS - fields
    )
    extra = sorted(
        fields - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state "
            + "; ".join(details)
        )
    if (
        doc["state_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state_version"
        )
    if (
        doc["state_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state_type"
        )
    sequence = doc["root_config_sequence"]
    if (
        not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state "
            "root_config_sequence must be a positive integer"
        )
    _validate_hex64(
        doc["root_config_sha256"],
        "witness set policy trust bundle trust root config state root_config_sha256",
    )
    _validate_key_id(
        doc["active_key_id"],
        "witness set policy trust bundle trust root config state active_key_id",
    )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state updated_at",
    )
    _validate_hex64(
        doc["state_sha256"],
        "witness set policy trust bundle trust root config state state_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state_sha256 mismatch"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验根策略配置防回滚状态文件。"""
    state_path = Path(path).expanduser()
    try:
        raw = state_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state(doc)


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
    doc: Any,
) -> dict[str, Any]:
    """严格校验根策略配置防回滚外部锚文档结构与 anchor_sha256 自校验。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor must be "
            "a JSON object"
        )
    fields = set(doc)
    allowed_fields = (
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_FIELDS
        | WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_CHAIN_FIELDS
    )
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_FIELDS
        - fields
    )
    extra = sorted(fields - allowed_fields)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            + "; ".join(details)
        )
    chain_present = (
        fields
        & WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_CHAIN_FIELDS
    )
    if chain_present:
        chain_missing = sorted(
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_CHAIN_FIELDS
            - fields
        )
        if chain_missing:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                "chain fields must be provided together: missing fields: "
                + ", ".join(chain_missing)
            )
    if (
        doc["anchor_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state anchor_version"
        )
    if (
        doc["anchor_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state anchor_type"
        )
    sequence = doc["min_root_config_sequence"]
    if (
        not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "min_root_config_sequence must be a positive integer"
        )
    _validate_hex64(
        doc["root_config_sha256"],
        "witness set policy trust bundle trust root config state anchor "
        "root_config_sha256",
    )
    _validate_key_id(
        doc["active_key_id"],
        "witness set policy trust bundle trust root config state anchor "
        "active_key_id",
    )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor updated_at",
    )
    if "anchor_sequence" in doc:
        anchor_sequence = doc["anchor_sequence"]
        if (
            not isinstance(anchor_sequence, int)
            or isinstance(anchor_sequence, bool)
            or anchor_sequence < 1
        ):
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                "anchor_sequence must be a positive integer"
            )
        previous_anchor_sha256 = doc["previous_anchor_sha256"]
        if anchor_sequence == 1:
            if previous_anchor_sha256 is not None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "sequence 1 previous_anchor_sha256 must be null"
                )
        else:
            _validate_hex64(
                previous_anchor_sha256,
                "witness set policy trust bundle trust root config state anchor "
                "previous_anchor_sha256",
            )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor "
        "anchor_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "anchor_sha256"}
    )
    if doc["anchor_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "anchor_sha256 mismatch"
        )
    return doc


def witness_set_policy_trust_bundle_trust_root_config_state_anchor_sha256(
    doc: dict[str, Any],
) -> str:
    """根策略配置状态外部锚规范摘要（包含 anchor_sha256）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(doc)
    return monitor._sha256_doc(doc)


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验根策略配置防回滚外部锚文件。"""
    anchor_path = Path(path).expanduser()
    try:
        raw = anchor_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(doc)


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
    doc: Any,
) -> dict[str, Any]:
    """严格校验根策略配置状态外部锚离线签名文档结构（不验签）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature " + "; ".join(details)
        )
    if (
        doc["signature_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state anchor signature signature_version"
        )
    if (
        doc["signature_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config "
            "state anchor signature signature_type"
        )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor "
        "signature anchor_sha256",
    )
    _validate_key_id(
        doc["signer_key_id"],
        "witness set policy trust bundle trust root config state anchor "
        "signature signer_key_id",
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature signature_algorithm must be ed25519"
        )
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature signature must be a non-empty base64 string"
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature signature must be valid base64"
        ) from exc
    if len(raw) != 64:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature signature must decode to 64 bytes"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验根策略配置状态外部锚离线签名文档。"""
    signature_path = Path(path).expanduser()
    try:
        raw = signature_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor signature: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor signature: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
    root_config: dict[str, Any],
    root_key: Any,
    root_key_id: str,
    *,
    updated_at: str | None = None,
    anchor_sequence: int | None = None,
    previous_anchor: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """由已加载的序列链根配置构建外部最低序号锚并由根私钥签发离线签名。

    可选传入 `anchor_sequence` 生成带 `previous_anchor_sha256` 的锚序列链：
    序列 1 的前序摘要为 null，序列 >1 必须提供已链接的前序锚且地板不得回退。
    """
    if not isinstance(root_config, dict) or root_config.get("mode") != "root_config":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "requires loaded root config"
        )
    if not root_config.get("chained"):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "requires chained root config"
        )
    if anchor_sequence is not None:
        if (
            not isinstance(anchor_sequence, int)
            or isinstance(anchor_sequence, bool)
            or anchor_sequence < 1
        ):
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                "anchor_sequence must be a positive integer"
            )
        if anchor_sequence == 1:
            if previous_anchor is not None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "sequence 1 cannot specify previous_anchor"
                )
            previous_anchor_sha256 = None
        else:
            if previous_anchor is None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    f"sequence {anchor_sequence} requires previous_anchor"
                )
            validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                previous_anchor
            )
            prev_sequence = previous_anchor.get("anchor_sequence")
            if prev_sequence is None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "previous anchor is not chained"
                )
            if prev_sequence != anchor_sequence - 1:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    f"previous anchor sequence {prev_sequence} does not match "
                    f"expected {anchor_sequence - 1}"
                )
            if (
                previous_anchor["min_root_config_sequence"]
                > root_config["config_sequence"]
            ):
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "min_root_config_sequence rollback relative to previous anchor: "
                    f"{root_config['config_sequence']} < "
                    f"{previous_anchor['min_root_config_sequence']}"
                )
            previous_anchor_sha256 = previous_anchor["anchor_sha256"]
    else:
        if previous_anchor is not None:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                "previous_anchor requires anchor_sequence"
            )
        previous_anchor_sha256 = None
    _validate_key_id(
        root_key_id,
        "witness set policy trust bundle trust root config state anchor "
        "signature signer_key_id",
    )
    anchor_doc: dict[str, Any] = {
        "anchor_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_VERSION
        ),
        "anchor_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_TYPE
        ),
        "min_root_config_sequence": root_config["config_sequence"],
        "root_config_sha256": root_config["config_sha256"],
        "active_key_id": root_config["active_key_id"],
        "updated_at": updated_at or anchor.utc_now(),
    }
    if anchor_sequence is not None:
        anchor_doc["anchor_sequence"] = anchor_sequence
        anchor_doc["previous_anchor_sha256"] = previous_anchor_sha256
    anchor_doc["anchor_sha256"] = monitor._sha256_doc(anchor_doc)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        anchor_doc
    )
    signature_doc: dict[str, Any] = {
        "signature_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_VERSION
        ),
        "signature_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_SIGNATURE_TYPE
        ),
        "anchor_sha256": anchor_doc["anchor_sha256"],
        "signer_key_id": root_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = root_key.sign(anchor._canonical_json(signature_doc).encode("utf-8"))
    signature_doc["signature"] = base64.b64encode(signature).decode("ascii")
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        signature_doc
    )
    return anchor_doc, signature_doc


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
    anchor_doc: dict[str, Any],
    signature_doc: dict[str, Any] | None,
    root_config: dict[str, Any] | None,
    *,
    require_active_root: bool = False,
) -> dict[str, Any]:
    """校验根策略配置状态外部锚摘要绑定与根钥离线签名（遵循根钥状态）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        anchor_doc
    )
    anchor_digest = anchor_doc["anchor_sha256"]
    if not isinstance(root_config, dict) or root_config.get("mode") != "root_config":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature verification requires loaded root config"
        )
    root_key_map = root_config.get("keys")
    if not isinstance(root_key_map, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor "
            "signature requires loaded root config keys"
        )
    root_key_ids = sorted(root_key_map)
    statuses = [
        entry.get("status", "active") if isinstance(entry, dict) else "active"
        for entry in root_key_map.values()
    ]
    root_active_count = int(statuses.count("active"))
    root_previous_count = int(statuses.count("previous_public_only"))
    root_revoked_count = int(statuses.count("revoked"))
    if signature_doc is None:
        return {
            "configured": False,
            "valid": False,
            "signature_valid": None,
            "anchor_sha256_matches": None,
            "signer_key_id": None,
            "signer_trusted": False,
            "root_key_id": None,
            "root_key_ids": root_key_ids,
            "trust_root_key_count": len(root_key_map),
            "root_trust_mode": root_config.get("mode"),
            "root_config_sha256": root_config.get("config_sha256"),
            "active_root_key_id": root_config.get("active_key_id"),
            "signer_root_status": None,
            "signer_root_active": False,
            "signer_root_revoked": False,
            "require_active_root": bool(require_active_root),
            "root_active_key_count": root_active_count,
            "root_previous_key_count": root_previous_count,
            "root_revoked_key_count": root_revoked_count,
            "signature_sha256": None,
            "anchor_sha256": anchor_digest,
            "signature_anchor_sha256": None,
            "errors": [
                "witness set policy trust bundle trust root config state anchor "
                "signature is required"
            ],
        }
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
        signature_doc
    )
    signature_sha256 = monitor._sha256_doc(signature_doc)
    errors: list[str] = []
    digest_matches = signature_doc["anchor_sha256"] == anchor_digest
    if not digest_matches:
        errors.append(
            "witness set policy trust bundle trust root config state anchor "
            "signature anchor_sha256 does not match anchor"
        )
    signer_key_id = signature_doc["signer_key_id"]
    entry = root_key_map.get(signer_key_id)
    signer_trusted = False
    signer_root_active = False
    signer_root_revoked = False
    signer_root_status: str | None = None
    signature_valid = False
    root_key_id = None
    if entry is None:
        signer_root_status = "untrusted"
        errors.append(
            "witness set policy trust bundle trust root config state anchor "
            f"signature signer root key is not trusted: {signer_key_id}"
        )
    else:
        root_key_id = entry["key_id"]
        signer_root_status = entry.get("status", "active")
        signer_trusted = signer_root_status in ("active", "previous_public_only")
        signer_root_active = signer_root_status == "active"
        signer_root_revoked = signer_root_status == "revoked"
        try:
            from cryptography.exceptions import InvalidSignature

            raw = base64.b64decode(signature_doc["signature"], validate=True)
            payload = anchor._canonical_json(
                {k: v for k, v in signature_doc.items() if k != "signature"}
            ).encode("utf-8")
            entry["public_key"].verify(raw, payload)
            signature_valid = True
        except (InvalidSignature, ValueError, TypeError):
            errors.append(
                "witness set policy trust bundle trust root config state anchor "
                "signature invalid"
            )
        except Exception:
            errors.append(
                "witness set policy trust bundle trust root config state anchor "
                "signature invalid"
            )
        if signer_root_revoked:
            reason = entry.get("revocation_reason")
            detail = (
                "witness set policy trust bundle trust root config state anchor "
                f"signature signer root key revoked: {signer_key_id}"
            )
            if reason:
                detail += f" ({reason})"
            errors.append(detail)
        elif signer_trusted and not signer_root_active and require_active_root:
            errors.append(
                "witness set policy trust bundle trust root config state anchor "
                f"signature signer root key is not active: {signer_key_id} "
                f"(status {signer_root_status})"
            )
    valid = bool(
        digest_matches
        and signature_valid
        and signer_trusted
        and not signer_root_revoked
        and (not require_active_root or signer_root_active)
        and not errors
    )
    return {
        "configured": True,
        "valid": valid,
        "signature_valid": signature_valid,
        "anchor_sha256_matches": digest_matches,
        "signer_key_id": signer_key_id,
        "signer_trusted": signer_trusted,
        "root_key_id": root_key_id,
        "root_key_ids": root_key_ids,
        "trust_root_key_count": len(root_key_map),
        "root_trust_mode": root_config.get("mode"),
        "root_config_sha256": root_config.get("config_sha256"),
        "active_root_key_id": root_config.get("active_key_id"),
        "signer_root_status": signer_root_status,
        "signer_root_active": signer_root_active,
        "signer_root_revoked": signer_root_revoked,
        "require_active_root": bool(require_active_root),
        "root_active_key_count": root_active_count,
        "root_previous_key_count": root_previous_count,
        "root_revoked_key_count": root_revoked_count,
        "signature_sha256": signature_sha256,
        "anchor_sha256": anchor_digest,
        "signature_anchor_sha256": signature_doc["anchor_sha256"],
        "errors": errors,
    }


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
    anchor_doc: dict[str, Any] | None,
    *,
    min_sequence: int | None = None,
    expect_sha256: str | None = None,
) -> dict[str, Any]:
    """校验部署级外部锚钉扎（最低锚序号与/或锚摘要）。"""
    errors: list[str] = []
    if min_sequence is not None and (
        not isinstance(min_sequence, int)
        or isinstance(min_sequence, bool)
        or min_sequence < 1
    ):
        raise ValueError("anchor min_sequence must be a positive integer")
    if expect_sha256 is not None:
        _validate_hex64(expect_sha256, "anchor expect_sha256")
    configured = min_sequence is not None or expect_sha256 is not None
    anchor_chained = bool(
        isinstance(anchor_doc, dict) and "anchor_sequence" in anchor_doc
    )
    anchor_sequence = (
        anchor_doc.get("anchor_sequence") if isinstance(anchor_doc, dict) else None
    )
    anchor_sha256 = (
        anchor_doc.get("anchor_sha256") if isinstance(anchor_doc, dict) else None
    )
    min_sequence_satisfied: bool | None = None
    sha256_matches: bool | None = None
    if configured and anchor_doc is None:
        errors.append("anchor is required for anchor pin")
    elif configured:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            anchor_doc
        )
        if min_sequence is not None:
            if not anchor_chained:
                min_sequence_satisfied = False
                errors.append("anchor pin requires chained anchor")
            else:
                min_sequence_satisfied = bool(anchor_sequence >= min_sequence)
                if not min_sequence_satisfied:
                    errors.append(
                        "anchor sequence below configured minimum: "
                        f"{anchor_sequence} < {min_sequence}"
                    )
        if expect_sha256 is not None:
            sha256_matches = bool(anchor_sha256 == expect_sha256)
            if not sha256_matches:
                errors.append(
                    "anchor sha256 does not match configured expect sha256"
                )
    valid = bool(not errors)
    return {
        "configured": bool(configured),
        "valid": valid,
        "anchor_chained": anchor_chained,
        "anchor_sequence": anchor_sequence,
        "min_sequence": min_sequence,
        "min_sequence_satisfied": min_sequence_satisfied,
        "expect_sha256": expect_sha256,
        "sha256_matches": sha256_matches,
        "anchor_sha256": anchor_sha256,
        "errors": errors,
    }

def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
    doc: Any,
) -> dict[str, Any]:
    """严格校验部署级锚钉扎策略文档结构与 pin_policy_sha256 自校验。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy " + "; ".join(details)
        )
    if (
        doc["pin_policy_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy pin_policy_version"
        )
    if (
        doc["pin_policy_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy pin_policy_type"
        )
    sequence = doc["pin_policy_sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy pin_policy_sequence must be a positive integer"
        )
    previous_sha256 = doc["previous_pin_policy_sha256"]
    if sequence == 1:
        if previous_sha256 is not None:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy sequence 1 previous_pin_policy_sha256 must be null"
            )
    else:
        _validate_hex64(
            previous_sha256,
            "witness set policy trust bundle trust root config state anchor pin "
            "policy previous_pin_policy_sha256",
        )
    if not isinstance(doc["require_active_root"], bool):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy require_active_root must be a boolean"
        )
    min_sequence = doc["anchor_min_sequence"]
    if (
        not isinstance(min_sequence, int)
        or isinstance(min_sequence, bool)
        or min_sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy anchor_min_sequence must be a positive integer"
        )
    expect_sha256 = doc["anchor_expect_sha256"]
    if expect_sha256 is not None:
        _validate_hex64(
            expect_sha256,
            "witness set policy trust bundle trust root config state anchor pin "
            "policy anchor_expect_sha256",
        )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy updated_at",
    )
    _validate_hex64(
        doc["pin_policy_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy pin_policy_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "pin_policy_sha256"}
    )
    if doc["pin_policy_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy pin_policy_sha256 mismatch"
        )
    return doc


def witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_sha256(
    doc: dict[str, Any],
) -> str:
    """部署级锚钉扎策略规范摘要（包含 pin_policy_sha256）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        doc
    )
    return monitor._sha256_doc(doc)


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验部署级锚钉扎策略文件。"""
    policy_path = Path(path).expanduser()
    try:
        raw = policy_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        doc
    )


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
    doc: Any,
) -> dict[str, Any]:
    """严格校验部署级锚钉扎策略离线签名文档结构（不验签）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature " + "; ".join(details)
        )
    if (
        doc["signature_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy signature signature_version"
        )
    if (
        doc["signature_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy signature signature_type"
        )
    _validate_hex64(
        doc["pin_policy_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy signature pin_policy_sha256",
    )
    _validate_key_id(
        doc["signer_key_id"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy signature signer_key_id",
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature signature_algorithm must be ed25519"
        )
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature signature must be a non-empty base64 string"
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature signature must be valid base64"
        ) from exc
    if len(raw) != 64:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature signature must decode to 64 bytes"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验部署级锚钉扎策略离线签名文档。"""
    signature_path = Path(path).expanduser()
    try:
        raw = signature_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy signature: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy signature: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
    root_config: dict[str, Any],
    root_key: Any,
    root_key_id: str,
    *,
    pin_policy_sequence: int,
    require_active_root: bool,
    anchor_min_sequence: int,
    anchor_expect_sha256: str | None = None,
    previous_pin_policy: dict[str, Any] | None = None,
    updated_at: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """构建部署级锚钉扎策略文档并由根钥私钥签发离线签名。"""
    if not isinstance(root_config, dict) or root_config.get("mode") != "root_config":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy requires loaded root config"
        )
    if (
        not isinstance(pin_policy_sequence, int)
        or isinstance(pin_policy_sequence, bool)
        or pin_policy_sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy pin_policy_sequence must be a positive integer"
        )
    if pin_policy_sequence == 1:
        if previous_pin_policy is not None:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy sequence 1 cannot specify previous_pin_policy"
            )
        previous_sha256 = None
    else:
        if previous_pin_policy is None:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy sequence {pin_policy_sequence} requires previous_pin_policy"
            )
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            previous_pin_policy
        )
        prev_sequence = previous_pin_policy["pin_policy_sequence"]
        if prev_sequence != pin_policy_sequence - 1:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy previous sequence {prev_sequence} does not match expected "
                f"{pin_policy_sequence - 1}"
            )
        previous_sha256 = previous_pin_policy["pin_policy_sha256"]
    if not isinstance(require_active_root, bool):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy require_active_root must be a boolean"
        )
    if (
        not isinstance(anchor_min_sequence, int)
        or isinstance(anchor_min_sequence, bool)
        or anchor_min_sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy anchor_min_sequence must be a positive integer"
        )
    if anchor_expect_sha256 is not None:
        anchor_expect_sha256 = _validate_hex64(
            anchor_expect_sha256,
            "witness set policy trust bundle trust root config state anchor pin "
            "policy anchor_expect_sha256",
        )
    _validate_key_id(
        root_key_id,
        "witness set policy trust bundle trust root config state anchor pin "
        "policy signature signer_key_id",
    )
    policy_doc: dict[str, Any] = {
        "pin_policy_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_VERSION
        ),
        "pin_policy_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_TYPE
        ),
        "pin_policy_sequence": pin_policy_sequence,
        "previous_pin_policy_sha256": previous_sha256,
        "require_active_root": require_active_root,
        "anchor_min_sequence": anchor_min_sequence,
        "anchor_expect_sha256": anchor_expect_sha256,
        "updated_at": updated_at or anchor.utc_now(),
    }
    policy_doc["pin_policy_sha256"] = monitor._sha256_doc(policy_doc)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        policy_doc
    )
    signature_doc: dict[str, Any] = {
        "signature_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_VERSION
        ),
        "signature_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_SIGNATURE_TYPE
        ),
        "pin_policy_sha256": policy_doc["pin_policy_sha256"],
        "signer_key_id": root_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = root_key.sign(anchor._canonical_json(signature_doc).encode("utf-8"))
    signature_doc["signature"] = base64.b64encode(signature).decode("ascii")
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        signature_doc
    )
    return policy_doc, signature_doc


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
    policy_doc: dict[str, Any],
    signature_doc: dict[str, Any] | None,
    root_config: dict[str, Any] | None,
    *,
    require_active_root: bool = False,
) -> dict[str, Any]:
    """校验部署级锚钉扎策略摘要绑定与根钥离线签名（遵循根钥状态）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        policy_doc
    )
    policy_digest = policy_doc["pin_policy_sha256"]
    if not isinstance(root_config, dict) or root_config.get("mode") != "root_config":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature verification requires loaded root config"
        )
    root_key_map = root_config.get("keys")
    if not isinstance(root_key_map, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature requires loaded root config keys"
        )
    root_key_ids = sorted(root_key_map)
    statuses = [
        entry.get("status", "active") if isinstance(entry, dict) else "active"
        for entry in root_key_map.values()
    ]
    root_active_count = int(statuses.count("active"))
    root_previous_count = int(statuses.count("previous_public_only"))
    root_revoked_count = int(statuses.count("revoked"))
    if signature_doc is None:
        return {
            "configured": False,
            "valid": False,
            "signature_valid": None,
            "pin_policy_sha256_matches": None,
            "signer_key_id": None,
            "signer_trusted": False,
            "root_key_id": None,
            "root_key_ids": root_key_ids,
            "trust_root_key_count": len(root_key_map),
            "root_trust_mode": root_config.get("mode"),
            "root_config_sha256": root_config.get("config_sha256"),
            "active_root_key_id": root_config.get("active_key_id"),
            "signer_root_status": None,
            "signer_root_active": False,
            "signer_root_revoked": False,
            "require_active_root": bool(require_active_root),
            "root_active_key_count": root_active_count,
            "root_previous_key_count": root_previous_count,
            "root_revoked_key_count": root_revoked_count,
            "signature_sha256": None,
            "pin_policy_sha256": policy_digest,
            "signature_pin_policy_sha256": None,
            "errors": [
                "witness set policy trust bundle trust root config state anchor pin "
                "policy signature is required"
            ],
        }
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
        signature_doc
    )
    signature_sha256 = monitor._sha256_doc(signature_doc)
    errors: list[str] = []
    digest_matches = signature_doc["pin_policy_sha256"] == policy_digest
    if not digest_matches:
        errors.append(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy signature pin_policy_sha256 does not match policy"
        )
    signer_key_id = signature_doc["signer_key_id"]
    entry = root_key_map.get(signer_key_id)
    signer_trusted = False
    signer_root_active = False
    signer_root_revoked = False
    signer_root_status: str | None = None
    signature_valid = False
    root_key_id = None
    if entry is None:
        signer_root_status = "untrusted"
        errors.append(
            "witness set policy trust bundle trust root config state anchor pin "
            f"policy signature signer root key is not trusted: {signer_key_id}"
        )
    else:
        root_key_id = entry["key_id"]
        signer_root_status = entry.get("status", "active")
        signer_trusted = signer_root_status in ("active", "previous_public_only")
        signer_root_active = signer_root_status == "active"
        signer_root_revoked = signer_root_status == "revoked"
        try:
            from cryptography.exceptions import InvalidSignature

            raw = base64.b64decode(signature_doc["signature"], validate=True)
            payload = anchor._canonical_json(
                {k: v for k, v in signature_doc.items() if k != "signature"}
            ).encode("utf-8")
            entry["public_key"].verify(raw, payload)
            signature_valid = True
        except (InvalidSignature, ValueError, TypeError):
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy signature invalid"
            )
        except Exception:
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy signature invalid"
            )
        if signer_root_revoked:
            reason = entry.get("revocation_reason")
            detail = (
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy signature signer root key revoked: {signer_key_id}"
            )
            if reason:
                detail += f" ({reason})"
            errors.append(detail)
        elif signer_trusted and not signer_root_active and require_active_root:
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy signature signer root key is not active: {signer_key_id} "
                f"(status {signer_root_status})"
            )
    valid = bool(
        digest_matches
        and signature_valid
        and signer_trusted
        and not signer_root_revoked
        and (not require_active_root or signer_root_active)
        and not errors
    )
    return {
        "configured": True,
        "valid": valid,
        "signature_valid": signature_valid,
        "pin_policy_sha256_matches": digest_matches,
        "signer_key_id": signer_key_id,
        "signer_trusted": signer_trusted,
        "root_key_id": root_key_id,
        "root_key_ids": root_key_ids,
        "trust_root_key_count": len(root_key_map),
        "root_trust_mode": root_config.get("mode"),
        "root_config_sha256": root_config.get("config_sha256"),
        "active_root_key_id": root_config.get("active_key_id"),
        "signer_root_status": signer_root_status,
        "signer_root_active": signer_root_active,
        "signer_root_revoked": signer_root_revoked,
        "require_active_root": bool(require_active_root),
        "root_active_key_count": root_active_count,
        "root_previous_key_count": root_previous_count,
        "root_revoked_key_count": root_revoked_count,
        "signature_sha256": signature_sha256,
        "pin_policy_sha256": policy_digest,
        "signature_pin_policy_sha256": signature_doc["pin_policy_sha256"],
        "errors": errors,
    }


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
    doc: Any,
) -> dict[str, Any]:
    """严格校验锚钉扎策略状态外部签名锚文档与 anchor_sha256 自校验。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor must be a JSON object"
        )
    fields = set(doc)
    allowed_fields = (
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_FIELDS
        | WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_CHAIN_FIELDS
    )
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_FIELDS
        - fields
    )
    extra = sorted(fields - allowed_fields)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor " + "; ".join(details)
        )
    chain_present = (
        fields
        & WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_CHAIN_FIELDS
    )
    if chain_present:
        chain_missing = sorted(
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_CHAIN_FIELDS
            - fields
        )
        if chain_missing:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor chain fields must be provided together: missing "
                "fields: " + ", ".join(chain_missing)
            )
    if (
        doc["anchor_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor anchor_version"
        )
    if (
        doc["anchor_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor anchor_type"
        )
    min_sequence = doc["min_pin_policy_sequence"]
    if (
        not isinstance(min_sequence, int)
        or isinstance(min_sequence, bool)
        or min_sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor min_pin_policy_sequence must be a positive integer"
        )
    _validate_hex64(
        doc["pin_policy_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor pin_policy_sha256",
    )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor updated_at",
    )
    if "anchor_sequence" in doc:
        anchor_sequence = doc["anchor_sequence"]
        if (
            not isinstance(anchor_sequence, int)
            or isinstance(anchor_sequence, bool)
            or anchor_sequence < 1
        ):
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor anchor_sequence must be a positive integer"
            )
        previous_anchor_sha256 = doc["previous_anchor_sha256"]
        if anchor_sequence == 1:
            if previous_anchor_sha256 is not None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "pin policy state anchor sequence 1 previous_anchor_sha256 must "
                    "be null"
                )
        else:
            _validate_hex64(
                previous_anchor_sha256,
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor previous_anchor_sha256",
            )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor anchor_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "anchor_sha256"}
    )
    if doc["anchor_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor anchor_sha256 mismatch"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验锚钉扎策略状态外部签名锚文件。"""
    anchor_path = Path(path).expanduser()
    try:
        raw = anchor_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        doc
    )


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
    doc: Any,
) -> dict[str, Any]:
    """严格校验锚钉扎策略状态外部锚离线签名文档结构（不验签）。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature " + "; ".join(details)
        )
    if (
        doc["signature_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor signature signature_version"
        )
    if (
        doc["signature_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor signature signature_type"
        )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor signature anchor_sha256",
    )
    _validate_key_id(
        doc["signer_key_id"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor signature signer_key_id",
    )
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature signature_algorithm must be ed25519"
        )
    signature = doc["signature"]
    if not isinstance(signature, str) or not signature.strip():
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature signature must be a non-empty base64 string"
        )
    try:
        raw = base64.b64decode(signature, validate=True)
    except Exception as exc:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature signature must be valid base64"
        ) from exc
    if len(raw) != 64:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature signature must decode to 64 bytes"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验锚钉扎策略状态外部锚离线签名文件。"""
    signature_path = Path(path).expanduser()
    try:
        raw = signature_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor signature: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor signature: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
    pin_policy_doc: dict[str, Any],
    root_key: Any,
    root_key_id: str,
    *,
    updated_at: str | None = None,
    anchor_sequence: int | None = None,
    previous_anchor: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """构建锚钉扎策略状态外部锚文档并由根钥私钥签发离线签名。

    可选传入 `anchor_sequence` 生成带 `previous_anchor_sha256` 的锚序列链：
    序列 1 的前序摘要为 null，序列 >1 必须提供已链接的前序锚且地板不得回退。
    """
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        pin_policy_doc
    )
    if anchor_sequence is not None:
        if (
            not isinstance(anchor_sequence, int)
            or isinstance(anchor_sequence, bool)
            or anchor_sequence < 1
        ):
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor anchor_sequence must be a positive integer"
            )
        if anchor_sequence == 1:
            if previous_anchor is not None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "pin policy state anchor sequence 1 cannot specify previous_anchor"
                )
            previous_anchor_sha256 = None
        else:
            if previous_anchor is None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    f"pin policy state anchor sequence {anchor_sequence} requires "
                    "previous_anchor"
                )
            validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
                previous_anchor
            )
            prev_sequence = previous_anchor.get("anchor_sequence")
            if prev_sequence is None:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "pin policy state anchor previous anchor is not chained"
                )
            if prev_sequence != anchor_sequence - 1:
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    f"pin policy state anchor previous anchor sequence {prev_sequence} "
                    f"does not match expected {anchor_sequence - 1}"
                )
            if (
                previous_anchor["min_pin_policy_sequence"]
                > pin_policy_doc["pin_policy_sequence"]
            ):
                raise ValueError(
                    "witness set policy trust bundle trust root config state anchor "
                    "pin policy state anchor min_pin_policy_sequence rollback relative "
                    "to previous anchor: "
                    f"{pin_policy_doc['pin_policy_sequence']} < "
                    f"{previous_anchor['min_pin_policy_sequence']}"
                )
            previous_anchor_sha256 = previous_anchor["anchor_sha256"]
    else:
        if previous_anchor is not None:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor previous_anchor requires anchor_sequence"
            )
        previous_anchor_sha256 = None
    _validate_key_id(
        root_key_id,
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor signature signer_key_id",
    )
    anchor_doc: dict[str, Any] = {
        "anchor_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_VERSION
        ),
        "anchor_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_TYPE
        ),
        "min_pin_policy_sequence": pin_policy_doc["pin_policy_sequence"],
        "pin_policy_sha256": pin_policy_doc["pin_policy_sha256"],
        "updated_at": updated_at or anchor.utc_now(),
    }
    if anchor_sequence is not None:
        anchor_doc["anchor_sequence"] = anchor_sequence
        anchor_doc["previous_anchor_sha256"] = previous_anchor_sha256
    anchor_doc["anchor_sha256"] = monitor._sha256_doc(anchor_doc)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        anchor_doc
    )
    signature_doc: dict[str, Any] = {
        "signature_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_VERSION
        ),
        "signature_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_SIGNATURE_TYPE
        ),
        "anchor_sha256": anchor_doc["anchor_sha256"],
        "signer_key_id": root_key_id,
        "signature_algorithm": "ed25519",
    }
    signature = root_key.sign(anchor._canonical_json(signature_doc).encode("utf-8"))
    signature_doc["signature"] = base64.b64encode(signature).decode("ascii")
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        signature_doc
    )
    return anchor_doc, signature_doc


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
    anchor_doc: dict[str, Any],
    signature_doc: dict[str, Any] | None,
    root_config: dict[str, Any] | None,
    *,
    require_active_root: bool = False,
) -> dict[str, Any]:
    """校验策略状态外部锚摘要绑定与根钥离线签名（遵循根钥状态）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        anchor_doc
    )
    anchor_digest = anchor_doc["anchor_sha256"]
    if not isinstance(root_config, dict) or root_config.get("mode") != "root_config":
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature verification requires loaded root config"
        )
    root_key_map = root_config.get("keys")
    if not isinstance(root_key_map, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature requires loaded root config keys"
        )
    root_key_ids = sorted(root_key_map)
    statuses = [
        entry.get("status", "active") if isinstance(entry, dict) else "active"
        for entry in root_key_map.values()
    ]
    root_active_count = int(statuses.count("active"))
    root_previous_count = int(statuses.count("previous_public_only"))
    root_revoked_count = int(statuses.count("revoked"))
    if signature_doc is None:
        return {
            "configured": False,
            "valid": False,
            "signature_valid": None,
            "anchor_sha256_matches": None,
            "signer_key_id": None,
            "signer_trusted": False,
            "root_key_id": None,
            "root_key_ids": root_key_ids,
            "trust_root_key_count": len(root_key_map),
            "root_trust_mode": root_config.get("mode"),
            "root_config_sha256": root_config.get("config_sha256"),
            "active_root_key_id": root_config.get("active_key_id"),
            "signer_root_status": None,
            "signer_root_active": False,
            "signer_root_revoked": False,
            "require_active_root": bool(require_active_root),
            "root_active_key_count": root_active_count,
            "root_previous_key_count": root_previous_count,
            "root_revoked_key_count": root_revoked_count,
            "signature_sha256": None,
            "anchor_sha256": anchor_digest,
            "signature_anchor_sha256": None,
            "min_pin_policy_sequence": anchor_doc["min_pin_policy_sequence"],
            "pin_policy_sha256": anchor_doc["pin_policy_sha256"],
            "errors": [
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor signature is required"
            ],
        }
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
        signature_doc
    )
    signature_sha256 = monitor._sha256_doc(signature_doc)
    errors: list[str] = []
    digest_matches = signature_doc["anchor_sha256"] == anchor_digest
    if not digest_matches:
        errors.append(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor signature anchor_sha256 does not match anchor"
        )
    signer_key_id = signature_doc["signer_key_id"]
    entry = root_key_map.get(signer_key_id)
    signer_trusted = False
    signer_root_active = False
    signer_root_revoked = False
    signer_root_status: str | None = None
    signature_valid = False
    root_key_id = None
    if entry is None:
        signer_root_status = "untrusted"
        errors.append(
            "witness set policy trust bundle trust root config state anchor pin "
            f"policy state anchor signature signer root key is not trusted: {signer_key_id}"
        )
    else:
        root_key_id = entry["key_id"]
        signer_root_status = entry.get("status", "active")
        signer_trusted = signer_root_status in ("active", "previous_public_only")
        signer_root_active = signer_root_status == "active"
        signer_root_revoked = signer_root_status == "revoked"
        try:
            from cryptography.exceptions import InvalidSignature

            raw = base64.b64decode(signature_doc["signature"], validate=True)
            payload = anchor._canonical_json(
                {k: v for k, v in signature_doc.items() if k != "signature"}
            ).encode("utf-8")
            entry["public_key"].verify(raw, payload)
            signature_valid = True
        except (InvalidSignature, ValueError, TypeError):
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor signature invalid"
            )
        except Exception:
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor signature invalid"
            )
        if signer_root_revoked:
            reason = entry.get("revocation_reason")
            detail = (
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy state anchor signature signer root key revoked: {signer_key_id}"
            )
            if reason:
                detail += f" ({reason})"
            errors.append(detail)
        elif signer_trusted and not signer_root_active and require_active_root:
            errors.append(
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy state anchor signature signer root key is not active: {signer_key_id} "
                f"(status {signer_root_status})"
            )
    valid = bool(
        digest_matches
        and signature_valid
        and signer_trusted
        and not signer_root_revoked
        and (not require_active_root or signer_root_active)
        and not errors
    )
    return {
        "configured": True,
        "valid": valid,
        "signature_valid": signature_valid,
        "anchor_sha256_matches": digest_matches,
        "signer_key_id": signer_key_id,
        "signer_trusted": signer_trusted,
        "root_key_id": root_key_id,
        "root_key_ids": root_key_ids,
        "trust_root_key_count": len(root_key_map),
        "root_trust_mode": root_config.get("mode"),
        "root_config_sha256": root_config.get("config_sha256"),
        "active_root_key_id": root_config.get("active_key_id"),
        "signer_root_status": signer_root_status,
        "signer_root_active": signer_root_active,
        "signer_root_revoked": signer_root_revoked,
        "require_active_root": bool(require_active_root),
        "root_active_key_count": root_active_count,
        "root_previous_key_count": root_previous_count,
        "root_revoked_key_count": root_revoked_count,
        "signature_sha256": signature_sha256,
        "anchor_sha256": anchor_digest,
        "signature_anchor_sha256": signature_doc["anchor_sha256"],
        "min_pin_policy_sequence": anchor_doc["min_pin_policy_sequence"],
        "pin_policy_sha256": anchor_doc["pin_policy_sha256"],
        "errors": errors,
    }


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
    doc: Any,
) -> dict[str, Any]:
    """严格校验策略状态外部锚持久化防回滚状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor state must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor state " + "; ".join(details)
        )
    if (
        doc["state_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor state state_version"
        )
    if (
        doc["state_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state anchor state state_type"
        )
    for field_name in ("anchor_sequence", "min_pin_policy_sequence"):
        value = doc[field_name]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                f"policy state anchor state {field_name} must be a positive integer"
            )
    _validate_hex64(
        doc["pin_policy_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor state pin_policy_sha256",
    )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor state anchor_sha256",
    )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor state updated_at",
    )
    _validate_hex64(
        doc["state_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state anchor state state_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor state state_sha256 mismatch"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验策略状态外部锚持久化防回滚状态文件。"""
    state_path = Path(path).expanduser()
    try:
        raw = state_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor state: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy state anchor state: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
    anchor_doc: dict[str, Any],
    *,
    updated_at: str | None = None,
) -> dict[str, Any]:
    """由已链接策略状态锚构建对应的初始/指定锚状态文档（离线引导使用）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
        anchor_doc
    )
    if "anchor_sequence" not in anchor_doc:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor is not chained: anchor_sequence and "
            "previous_anchor_sha256 are required"
        )
    state: dict[str, Any] = {
        "state_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_VERSION
        ),
        "state_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_TYPE
        ),
        "anchor_sequence": anchor_doc["anchor_sequence"],
        "min_pin_policy_sequence": anchor_doc["min_pin_policy_sequence"],
        "pin_policy_sha256": anchor_doc["pin_policy_sha256"],
        "anchor_sha256": anchor_doc["anchor_sha256"],
        "updated_at": updated_at or anchor.utc_now(),
    }
    state["state_sha256"] = monitor._sha256_doc(state)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        state
    )
    return state


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
    anchor_doc: dict[str, Any] | None,
    state: dict[str, Any] | None,
    *,
    require_state: bool = False,
) -> dict[str, Any]:
    """校验策略状态锚序列链与持久化锚状态：拒绝回滚、同序号分叉、跳号与地板回退。"""
    errors: list[str] = []
    configured = anchor_doc is not None
    if anchor_doc is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            anchor_doc
        )
    else:
        errors.append("anchor is required for anchor state transition")
    chained = bool(configured and "anchor_sequence" in anchor_doc)
    sequence = int(anchor_doc.get("anchor_sequence", 0)) if configured else 0
    anchor_sha256 = anchor_doc.get("anchor_sha256") if configured else None
    previous_sha256 = (
        anchor_doc.get("previous_anchor_sha256") if configured else None
    )
    min_sequence = (
        anchor_doc.get("min_pin_policy_sequence") if configured else None
    )
    pin_policy_sha256 = anchor_doc.get("pin_policy_sha256") if configured else None
    state_sequence: int | None = None
    state_min_sequence: int | None = None
    state_anchor_sha256: str | None = None
    state_pin_policy_sha256: str | None = None
    state_sha256: str | None = None
    if state is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state
        )
        state_sequence = state["anchor_sequence"]
        state_min_sequence = state["min_pin_policy_sequence"]
        state_anchor_sha256 = state["anchor_sha256"]
        state_pin_policy_sha256 = state["pin_policy_sha256"]
        state_sha256 = state["state_sha256"]
    if configured and not chained:
        errors.append(
            "anchor is not chained: anchor_sequence and previous_anchor_sha256 "
            "are required"
        )
    transition = "invalid"
    if configured and chained and not errors:
        if state is None:
            if require_state:
                errors.append("anchor state is required")
            elif sequence != 1:
                errors.append(
                    f"anchor sequence {sequence} requires persisted anchor state"
                )
            else:
                transition = "initial"
        elif sequence < state_sequence:
            errors.append(
                "anchor rollback detected: sequence "
                f"{sequence} < persisted sequence {state_sequence}"
            )
        elif sequence == state_sequence:
            if (
                anchor_sha256 != state_anchor_sha256
                or min_sequence != state_min_sequence
                or pin_policy_sha256 != state_pin_policy_sha256
            ):
                errors.append(
                    f"anchor fork at persisted sequence {state_sequence}: "
                    "anchor_sha256 or floor fields differ"
                )
            else:
                transition = "idempotent"
        else:
            if sequence != state_sequence + 1:
                errors.append(
                    "anchor sequence gap: "
                    f"{sequence} != persisted sequence {state_sequence} + 1"
                )
            if previous_sha256 != state_anchor_sha256:
                errors.append(
                    "previous_anchor_sha256 does not match persisted anchor sha256"
                )
            if min_sequence < state_min_sequence:
                errors.append(
                    "anchor min pin policy sequence rollback detected: "
                    f"{min_sequence} < persisted {state_min_sequence}"
                )
            if not errors:
                transition = "advance"
    return {
        "configured": configured,
        "chained": chained,
        "anchor_sequence": sequence,
        "anchor_sha256": anchor_sha256,
        "previous_anchor_sha256": previous_sha256,
        "min_pin_policy_sequence": min_sequence,
        "pin_policy_sha256": pin_policy_sha256,
        "state_checked": state is not None,
        "state_sequence": state_sequence,
        "state_min_pin_policy_sequence": state_min_sequence,
        "state_pin_policy_sha256": state_pin_policy_sha256,
        "state_anchor_sha256": state_anchor_sha256,
        "state_sha256": state_sha256,
        "require_state": bool(require_state),
        "transition": transition,
        "valid": not errors,
        "errors": errors,
    }


def _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
        doc
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-pin-anchor-state-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
    path: str | Path,
    anchor_doc: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
    require_state: bool = False,
) -> tuple[dict[str, Any], bool]:
    """按策略状态锚序列链推进持久化锚状态：拒绝回滚、分叉、跳号与地板回退。"""
    from external_anchor import utc_now as _utc_now

    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        existing = None
        if state_path.exists():
            existing = load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
                state_path
            )
        report = verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
            anchor_doc, existing, require_state=require_state
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state anchor state invalid: "
                + "; ".join(report["errors"][:5])
            )
        if report["transition"] == "idempotent":
            return existing, False
        state: dict[str, Any] = {
            "state_version": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_VERSION
            ),
            "state_type": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_ANCHOR_STATE_TYPE
            ),
            "anchor_sequence": anchor_doc["anchor_sequence"],
            "min_pin_policy_sequence": anchor_doc["min_pin_policy_sequence"],
            "pin_policy_sha256": anchor_doc["pin_policy_sha256"],
            "anchor_sha256": anchor_doc["anchor_sha256"],
            "updated_at": _utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state
        )
        _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
            state_path, state
        )
        return state, True


def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
    doc: Any,
) -> dict[str, Any]:
    """严格校验部署级锚钉扎策略持久化防回滚状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state " + "; ".join(details)
        )
    if (
        doc["state_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state state_version"
        )
    if (
        doc["state_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor pin policy state state_type"
        )
    sequence = doc["pin_policy_sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state pin_policy_sequence must be a positive integer"
        )
    _validate_hex64(
        doc["pin_policy_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state pin_policy_sha256",
    )
    if not isinstance(doc["require_active_root"], bool):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state require_active_root must be a boolean"
        )
    min_sequence = doc["anchor_min_sequence"]
    if (
        not isinstance(min_sequence, int)
        or isinstance(min_sequence, bool)
        or min_sequence < 1
    ):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor_min_sequence must be a positive integer"
        )
    expect_sha256 = doc["anchor_expect_sha256"]
    if expect_sha256 is not None:
        _validate_hex64(
            expect_sha256,
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state anchor_expect_sha256",
        )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state updated_at",
    )
    _validate_hex64(
        doc["state_sha256"],
        "witness set policy trust bundle trust root config state anchor pin "
        "policy state state_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor pin "
            "policy state state_sha256 mismatch"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验部署级锚钉扎策略持久化防回滚状态文件。"""
    state_path = Path(path).expanduser()
    try:
        raw = state_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor pin policy state: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor pin policy state: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
    policy_doc: dict[str, Any],
    *,
    updated_at: str | None = None,
) -> dict[str, Any]:
    """由部署级锚钉扎策略构建对应的初始/指定防回滚状态文档。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
        policy_doc
    )
    state: dict[str, Any] = {
        "state_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_VERSION
        ),
        "state_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_TYPE
        ),
        "pin_policy_sequence": policy_doc["pin_policy_sequence"],
        "pin_policy_sha256": policy_doc["pin_policy_sha256"],
        "require_active_root": policy_doc["require_active_root"],
        "anchor_min_sequence": policy_doc["anchor_min_sequence"],
        "anchor_expect_sha256": policy_doc["anchor_expect_sha256"],
        "updated_at": updated_at or anchor.utc_now(),
    }
    state["state_sha256"] = monitor._sha256_doc(state)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        state
    )
    return state


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
    policy_doc: dict[str, Any] | None,
    state: dict[str, Any] | None,
    *,
    require_state: bool = False,
    anchor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """校验锚钉扎策略序列链、持久化状态与外部锚地板；拒绝回滚/分叉/跳号。"""
    errors: list[str] = []
    configured = policy_doc is not None
    sequence = 0
    policy_sha256: str | None = None
    previous_sha256: str | None = None
    require_active_root: bool | None = None
    min_sequence: int | None = None
    expect_sha256: str | None = None
    if policy_doc is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
            policy_doc
        )
        sequence = policy_doc["pin_policy_sequence"]
        policy_sha256 = policy_doc["pin_policy_sha256"]
        previous_sha256 = policy_doc["previous_pin_policy_sha256"]
        require_active_root = policy_doc["require_active_root"]
        min_sequence = policy_doc["anchor_min_sequence"]
        expect_sha256 = policy_doc["anchor_expect_sha256"]
    else:
        errors.append("anchor pin policy is required for anchor pin policy state transition")
    state_sequence: int | None = None
    state_policy_sha256: str | None = None
    state_require_active_root: bool | None = None
    state_min_sequence: int | None = None
    state_expect_sha256: str | None = None
    state_sha256: str | None = None
    if state is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state
        )
        state_sequence = state["pin_policy_sequence"]
        state_policy_sha256 = state["pin_policy_sha256"]
        state_require_active_root = state["require_active_root"]
        state_min_sequence = state["anchor_min_sequence"]
        state_expect_sha256 = state["anchor_expect_sha256"]
        state_sha256 = state["state_sha256"]
    anchor_min_sequence: int | None = None
    anchor_policy_sha256: str | None = None
    anchor_sha256: str | None = None
    state_below_anchor_floor = False
    if anchor is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
            anchor
        )
        anchor_min_sequence = anchor["min_pin_policy_sequence"]
        anchor_policy_sha256 = anchor["pin_policy_sha256"]
        anchor_sha256 = anchor["anchor_sha256"]
        if state is not None and state_sequence < anchor_min_sequence:
            state_below_anchor_floor = True
            errors.append(
                "anchor pin policy state rollback below anchor floor: persisted "
                f"sequence {state_sequence} < anchor floor {anchor_min_sequence}"
            )
        if sequence < anchor_min_sequence:
            errors.append(
                "anchor pin policy rollback below anchor floor: sequence "
                f"{sequence} < anchor floor {anchor_min_sequence}"
            )
        elif sequence == anchor_min_sequence and policy_sha256 != anchor_policy_sha256:
            errors.append(
                f"anchor pin policy fork at anchor floor {anchor_min_sequence}: "
                "pin_policy_sha256 differs"
            )
        if state is None:
            errors.append(
                "anchor pin policy state is required when state anchor is configured"
            )
    transition = "invalid"
    if configured and not errors:
        if state is None:
            if require_state:
                errors.append("anchor pin policy state is required")
            elif sequence != 1:
                errors.append(
                    f"anchor pin policy sequence {sequence} requires persisted "
                    "anchor pin policy state"
                )
            else:
                transition = "initial"
        elif sequence < state_sequence:
            errors.append(
                "anchor pin policy rollback detected: sequence "
                f"{sequence} < persisted sequence {state_sequence}"
            )
        elif sequence == state_sequence:
            if (
                policy_sha256 != state_policy_sha256
                or require_active_root != state_require_active_root
                or min_sequence != state_min_sequence
                or expect_sha256 != state_expect_sha256
            ):
                errors.append(
                    f"anchor pin policy fork at persisted sequence {state_sequence}: "
                    "pin_policy_sha256 or pin fields differ"
                )
            else:
                transition = "idempotent"
        else:
            if sequence != state_sequence + 1:
                errors.append(
                    "anchor pin policy sequence gap: "
                    f"{sequence} != persisted sequence {state_sequence} + 1"
                )
            if previous_sha256 != state_policy_sha256:
                errors.append(
                    "previous_pin_policy_sha256 does not match persisted anchor pin "
                    "policy sha256"
                )
            if not errors:
                transition = "advance"
    return {
        "configured": configured,
        "pin_policy_sequence": sequence,
        "pin_policy_sha256": policy_sha256,
        "previous_pin_policy_sha256": previous_sha256,
        "require_active_root": require_active_root,
        "anchor_min_sequence": min_sequence,
        "anchor_expect_sha256": expect_sha256,
        "state_checked": state is not None,
        "state_sequence": state_sequence,
        "state_pin_policy_sha256": state_policy_sha256,
        "state_require_active_root": state_require_active_root,
        "state_anchor_min_sequence": state_min_sequence,
        "state_anchor_expect_sha256": state_expect_sha256,
        "state_sha256": state_sha256,
        "require_state": bool(require_state),
        "anchor_configured": anchor is not None,
        "anchor_min_sequence": anchor_min_sequence,
        "anchor_pin_policy_sha256": anchor_policy_sha256,
        "anchor_sha256": anchor_sha256,
        "state_below_anchor_floor": state_below_anchor_floor,
        "transition": transition,
        "valid": not errors,
        "errors": errors,
    }


def _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
        doc
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=".witness-anchor-pin-policy-state-",
        suffix=".tmp",
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
    path: str | Path,
    policy_doc: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
    require_state: bool = False,
    anchor: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    """按部署级锚钉扎策略序列链与外部锚地板推进状态，拒绝回滚、分叉与跳号。"""
    from external_anchor import utc_now as _utc_now

    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        existing = None
        if state_path.exists():
            existing = load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                state_path
            )
        report = verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
            policy_doc, existing, require_state=require_state, anchor=anchor
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor pin "
                "policy state invalid: " + "; ".join(report["errors"][:5])
            )
        if report["transition"] == "idempotent":
            return existing, False
        state: dict[str, Any] = {
            "state_version": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_VERSION
            ),
            "state_type": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_PIN_POLICY_STATE_TYPE
            ),
            "pin_policy_sequence": policy_doc["pin_policy_sequence"],
            "pin_policy_sha256": policy_doc["pin_policy_sha256"],
            "require_active_root": policy_doc["require_active_root"],
            "anchor_min_sequence": policy_doc["anchor_min_sequence"],
            "anchor_expect_sha256": policy_doc["anchor_expect_sha256"],
            "updated_at": _utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state
        )
        _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
            state_path, state
        )
        return state, True


def verify_witness_set_policy_trust_bundle_trust_root_config_transition(
    root_config: dict[str, Any] | None,
    state: dict[str, Any] | None,
    *,
    require_state: bool = False,
    anchor: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """校验根策略配置序列链、持久化状态与外部签名锚地板；拒绝回滚/分叉/跳号。"""
    errors: list[str] = []
    configured = isinstance(root_config, dict) and root_config.get("mode") == "root_config"
    chained = bool(configured and root_config.get("chained"))
    config_sequence = (
        int(root_config.get("config_sequence", 0)) if configured else 0
    )
    config_sha256 = root_config.get("config_sha256") if configured else None
    previous_sha = (
        root_config.get("previous_config_sha256") if configured else None
    )
    active_key_id = root_config.get("active_key_id") if configured else None
    anchor_min_sequence: int | None = None
    anchor_root_config_sha256: str | None = None
    anchor_active_key_id: str | None = None
    anchor_sha256: str | None = None
    if anchor is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            anchor
        )
        anchor_min_sequence = anchor["min_root_config_sequence"]
        anchor_root_config_sha256 = anchor["root_config_sha256"]
        anchor_active_key_id = anchor["active_key_id"]
        anchor_sha256 = anchor["anchor_sha256"]
    if root_config is not None and not configured:
        errors.append(
            "root config transition requires loaded root config (mode=root_config)"
        )
    if configured and not chained:
        errors.append(
            "root config is not chained: root_config_sequence and "
            "previous_root_config_sha256 are required"
        )
    state_sequence: int | None = None
    state_sha256: str | None = None
    state_previous_sha: str | None = None
    state_active_key_id: str | None = None
    if state is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state(state)
        state_sequence = state["root_config_sequence"]
        state_sha256 = state["root_config_sha256"]
        state_previous_sha = state_sha256
        state_active_key_id = state["active_key_id"]
    state_below_anchor_floor = False
    if anchor is not None and configured:
        if state_sequence is not None and state_sequence < anchor_min_sequence:
            state_below_anchor_floor = True
            errors.append(
                "root config state rollback below anchor floor: persisted "
                f"sequence {state_sequence} < anchor floor {anchor_min_sequence}"
            )
        if config_sequence < anchor_min_sequence:
            errors.append(
                "root config rollback below anchor floor: sequence "
                f"{config_sequence} < anchor floor {anchor_min_sequence}"
            )
        elif config_sequence == anchor_min_sequence and (
            config_sha256 != anchor_root_config_sha256
            or active_key_id != anchor_active_key_id
        ):
            errors.append(
                f"root config fork at anchor floor {anchor_min_sequence}: "
                "root_config_sha256 or active_key_id differs"
            )
        if state is None:
            errors.append(
                "root config state is required when state anchor is configured"
            )
    transition = "invalid"
    if configured and chained and not errors:
        if state is None:
            if require_state:
                errors.append("root config state is required")
            elif config_sequence != 1:
                errors.append(
                    f"root config sequence {config_sequence} requires persisted "
                    "root config state"
                )
            else:
                transition = "initial"
        elif config_sequence < state_sequence:
            errors.append(
                "root config rollback detected: sequence "
                f"{config_sequence} < persisted sequence {state_sequence}"
            )
        elif config_sequence == state_sequence:
            if (
                config_sha256 != state_sha256
                or active_key_id != state_active_key_id
            ):
                errors.append(
                    f"root config fork at persisted sequence {state_sequence}: "
                    "root_config_sha256 or active_key_id differs"
                )
            else:
                transition = "idempotent"
        else:
            if config_sequence != state_sequence + 1:
                errors.append(
                    "root config sequence gap: "
                    f"{config_sequence} != persisted sequence {state_sequence} + 1"
                )
            if previous_sha != state_previous_sha:
                errors.append(
                    "previous_root_config_sha256 does not match persisted "
                    "root config sha256"
                )
            if not errors:
                transition = "advance"
    return {
        "configured": configured,
        "chained": chained,
        "config_sequence": config_sequence,
        "config_sha256": config_sha256,
        "previous_config_sha256": previous_sha,
        "active_key_id": active_key_id,
        "state_checked": state is not None,
        "state_sequence": state_sequence,
        "state_sha256": state_sha256,
        "state_previous_config_sha256": state_previous_sha,
        "state_active_key_id": state_active_key_id,
        "require_state": bool(require_state),
        "anchor_configured": anchor is not None,
        "anchor_min_sequence": anchor_min_sequence,
        "anchor_root_config_sha256": anchor_root_config_sha256,
        "anchor_active_key_id": anchor_active_key_id,
        "anchor_sha256": anchor_sha256,
        "state_below_anchor_floor": state_below_anchor_floor,
        "transition": transition,
        "valid": not errors,
        "errors": errors,
    }


def _write_witness_set_policy_trust_bundle_trust_root_config_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_trust_bundle_trust_root_config_state(doc)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-root-config-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_trust_bundle_trust_root_config_state(
    path: str | Path,
    root_config: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
    anchor: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], bool]:
    """按根配置序列链与外部锚地板推进状态：拒绝回滚、分叉、跳号与前序摘要失配。"""
    from external_anchor import utc_now as _utc_now

    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        existing = None
        if state_path.exists():
            existing = load_witness_set_policy_trust_bundle_trust_root_config_state(
                state_path
            )
        report = verify_witness_set_policy_trust_bundle_trust_root_config_transition(
            root_config, existing, anchor=anchor
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state invalid: "
                + "; ".join(report["errors"][:5])
            )
        if report["transition"] == "idempotent":
            return existing, False
        state: dict[str, Any] = {
            "state_version": WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_VERSION,
            "state_type": WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_TYPE,
            "root_config_sequence": root_config["config_sequence"],
            "root_config_sha256": root_config["config_sha256"],
            "active_key_id": root_config["active_key_id"],
            "updated_at": _utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_trust_bundle_trust_root_config_state(state)
        _write_witness_set_policy_trust_bundle_trust_root_config_state(state_path, state)
        return state, True



def validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
    doc: Any,
) -> dict[str, Any]:
    """严格校验外部锚持久化防回滚状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor state "
            "must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(
        WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_FIELDS
        - fields
    )
    extra = sorted(
        fields
        - WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_FIELDS
    )
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor state "
            + "; ".join(details)
        )
    if (
        doc["state_version"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_VERSION
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor state state_version"
        )
    if (
        doc["state_type"]
        != WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_TYPE
    ):
        raise ValueError(
            "unsupported witness set policy trust bundle trust root config state "
            "anchor state state_type"
        )
    for field_name in ("anchor_sequence", "min_root_config_sequence"):
        value = doc[field_name]
        if not isinstance(value, int) or isinstance(value, bool) or value < 1:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor "
                f"state {field_name} must be a positive integer"
            )
    _validate_hex64(
        doc["anchor_sha256"],
        "witness set policy trust bundle trust root config state anchor state "
        "anchor_sha256",
    )
    _validate_hex64(
        doc["root_config_sha256"],
        "witness set policy trust bundle trust root config state anchor state "
        "root_config_sha256",
    )
    _validate_key_id(
        doc["active_key_id"],
        "witness set policy trust bundle trust root config state anchor state "
        "active_key_id",
    )
    _validate_iso_utc(
        doc["updated_at"],
        "witness set policy trust bundle trust root config state anchor state "
        "updated_at",
    )
    _validate_hex64(
        doc["state_sha256"],
        "witness set policy trust bundle trust root config state anchor state "
        "state_sha256",
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor state "
            "state_sha256 mismatch"
        )
    return doc


def load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
    path: str | Path,
) -> dict[str, Any]:
    """读取并严格校验外部锚持久化防回滚状态文件。"""
    state_path = Path(path).expanduser()
    try:
        raw = state_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(
            "failed to read witness set policy trust bundle trust root config "
            f"state anchor state: {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            "invalid JSON in witness set policy trust bundle trust root config "
            f"state anchor state: {exc.msg}"
        ) from exc
    return validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        doc
    )


def build_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
    anchor_doc: dict[str, Any],
    *,
    updated_at: str | None = None,
) -> dict[str, Any]:
    """由已链接外部锚构建对应的初始/指定锚状态文档（离线引导使用）。"""
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
        anchor_doc
    )
    if "anchor_sequence" not in anchor_doc:
        raise ValueError(
            "witness set policy trust bundle trust root config state anchor is not "
            "chained: anchor_sequence and previous_anchor_sha256 are required"
        )
    state: dict[str, Any] = {
        "state_version": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_VERSION
        ),
        "state_type": (
            WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_TYPE
        ),
        "anchor_sequence": anchor_doc["anchor_sequence"],
        "min_root_config_sequence": anchor_doc["min_root_config_sequence"],
        "anchor_sha256": anchor_doc["anchor_sha256"],
        "root_config_sha256": anchor_doc["root_config_sha256"],
        "active_key_id": anchor_doc["active_key_id"],
        "updated_at": updated_at or anchor.utc_now(),
    }
    state["state_sha256"] = monitor._sha256_doc(state)
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
        state
    )
    return state


def verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
    anchor_doc: dict[str, Any] | None,
    state: dict[str, Any] | None,
    *,
    require_state: bool = False,
) -> dict[str, Any]:
    """校验外部锚序列链与持久化锚状态：拒绝回滚、同序号分叉、跳号与地板回退。"""
    errors: list[str] = []
    configured = anchor_doc is not None
    if anchor_doc is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
            anchor_doc
        )
    else:
        errors.append("anchor is required for anchor state transition")
    chained = bool(configured and "anchor_sequence" in anchor_doc)
    sequence = int(anchor_doc.get("anchor_sequence", 0)) if configured else 0
    anchor_sha256 = anchor_doc.get("anchor_sha256") if configured else None
    previous_sha256 = (
        anchor_doc.get("previous_anchor_sha256") if configured else None
    )
    min_sequence = (
        anchor_doc.get("min_root_config_sequence") if configured else None
    )
    root_config_sha256 = (
        anchor_doc.get("root_config_sha256") if configured else None
    )
    active_key_id = anchor_doc.get("active_key_id") if configured else None
    state_sequence: int | None = None
    state_min_sequence: int | None = None
    state_anchor_sha256: str | None = None
    state_root_config_sha256: str | None = None
    state_active_key_id: str | None = None
    state_sha256: str | None = None
    if state is not None:
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state
        )
        state_sequence = state["anchor_sequence"]
        state_min_sequence = state["min_root_config_sequence"]
        state_anchor_sha256 = state["anchor_sha256"]
        state_root_config_sha256 = state["root_config_sha256"]
        state_active_key_id = state["active_key_id"]
        state_sha256 = state["state_sha256"]
    if configured and not chained:
        errors.append(
            "anchor is not chained: anchor_sequence and previous_anchor_sha256 "
            "are required"
        )
    transition = "invalid"
    if configured and chained and not errors:
        if state is None:
            if require_state:
                errors.append("anchor state is required")
            elif sequence != 1:
                errors.append(
                    f"anchor sequence {sequence} requires persisted anchor state"
                )
            else:
                transition = "initial"
        elif sequence < state_sequence:
            errors.append(
                "anchor rollback detected: sequence "
                f"{sequence} < persisted sequence {state_sequence}"
            )
        elif sequence == state_sequence:
            if (
                anchor_sha256 != state_anchor_sha256
                or min_sequence != state_min_sequence
                or root_config_sha256 != state_root_config_sha256
                or active_key_id != state_active_key_id
            ):
                errors.append(
                    f"anchor fork at persisted sequence {state_sequence}: "
                    "anchor_sha256 or floor fields differ"
                )
            else:
                transition = "idempotent"
        else:
            if sequence != state_sequence + 1:
                errors.append(
                    "anchor sequence gap: "
                    f"{sequence} != persisted sequence {state_sequence} + 1"
                )
            if previous_sha256 != state_anchor_sha256:
                errors.append(
                    "previous_anchor_sha256 does not match persisted anchor sha256"
                )
            if min_sequence < state_min_sequence:
                errors.append(
                    "anchor min root config sequence rollback detected: "
                    f"{min_sequence} < persisted {state_min_sequence}"
                )
            if not errors:
                transition = "advance"
    return {
        "configured": configured,
        "chained": chained,
        "anchor_sequence": sequence,
        "anchor_sha256": anchor_sha256,
        "previous_anchor_sha256": previous_sha256,
        "min_root_config_sequence": min_sequence,
        "root_config_sha256": root_config_sha256,
        "active_key_id": active_key_id,
        "state_checked": state is not None,
        "state_sequence": state_sequence,
        "state_min_root_config_sequence": state_min_sequence,
        "state_anchor_sha256": state_anchor_sha256,
        "state_root_config_sha256": state_root_config_sha256,
        "state_active_key_id": state_active_key_id,
        "state_sha256": state_sha256,
        "require_state": bool(require_state),
        "transition": transition,
        "valid": not errors,
        "errors": errors,
    }


def _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(doc)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-anchor-state-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
    path: str | Path,
    anchor_doc: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
    require_state: bool = False,
) -> tuple[dict[str, Any], bool]:
    """按外部锚序列链推进持久化锚状态：拒绝回滚、分叉、跳号与地板回退。"""
    from external_anchor import utc_now as _utc_now

    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        existing = None
        if state_path.exists():
            existing = load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                state_path
            )
        report = verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
            anchor_doc, existing, require_state=require_state
        )
        if not report["valid"]:
            raise ValueError(
                "witness set policy trust bundle trust root config state anchor state "
                "invalid: " + "; ".join(report["errors"][:5])
            )
        if report["transition"] == "idempotent":
            return existing, False
        state: dict[str, Any] = {
            "state_version": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_VERSION
            ),
            "state_type": (
                WITNESS_SET_POLICY_TRUST_BUNDLE_TRUST_ROOT_CONFIG_STATE_ANCHOR_STATE_TYPE
            ),
            "anchor_sequence": anchor_doc["anchor_sequence"],
            "min_root_config_sequence": anchor_doc["min_root_config_sequence"],
            "anchor_sha256": anchor_doc["anchor_sha256"],
            "root_config_sha256": anchor_doc["root_config_sha256"],
            "active_key_id": anchor_doc["active_key_id"],
            "updated_at": _utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state
        )
        _write_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
            state_path, state
        )
        return state, True

def verify_witness_set_policy_trust_bundle_trust_config_signature(
    trust: dict[str, Any],
    signature_doc: dict[str, Any] | None,
    root_keys: dict[str, Any] | None,
    *,
    require_signature: bool = False,
    require_active_root: bool = False,
) -> dict[str, Any]:
    """校验信任根文件离线签名、摘要绑定与根公钥信任（支持根钥状态）。"""
    if not isinstance(trust, dict) or not isinstance(trust.get("config_sha256"), str):
        raise ValueError(
            "witness set policy trust bundle trust config must be loaded trust config"
        )
    expected_sha = trust["config_sha256"]
    _validate_hex64(
        expected_sha,
        "witness set policy trust bundle trust config config_sha256",
    )
    root_key_map: dict[str, Any] = {}
    root_mode = "none"
    root_config_sha256: str | None = None
    active_root_key_id: str | None = None
    root_active_count = 0
    root_previous_count = 0
    root_revoked_count = 0
    if root_keys is not None:
        if not isinstance(root_keys, dict) or not isinstance(
            root_keys.get("keys"), dict
        ):
            raise ValueError(
                "witness set policy trust bundle trust root public keys must be "
                "loaded root public keys"
            )
        root_key_map = root_keys["keys"]
        root_mode = root_keys.get("mode") or "public_keys"
        root_config_sha256 = root_keys.get("config_sha256")
        active_root_key_id = root_keys.get("active_key_id")
        statuses = [
            entry.get("status", "active") if isinstance(entry, dict) else "active"
            for entry in root_key_map.values()
        ]
        root_active_count = int(
            root_keys.get("active_key_count", statuses.count("active"))
        )
        root_previous_count = int(
            root_keys.get(
                "previous_key_count", statuses.count("previous_public_only")
            )
        )
        root_revoked_count = int(
            root_keys.get("revoked_key_count", statuses.count("revoked"))
        )
    root_key_ids = sorted(root_key_map)
    if signature_doc is None:
        errors: list[str] = []
        if root_key_map:
            errors.append(
                "witness set policy trust bundle trust root public key requires "
                "trust config signature"
            )
        if require_signature:
            errors.append(
                "witness set policy trust bundle trust config signature is required"
            )
        return {
            "configured": False,
            "signature_required": bool(require_signature),
            "valid": not errors,
            "signature_valid": None,
            "trust_config_sha256_matches": None,
            "signer_key_id": None,
            "signer_trusted": False,
            "root_key_id": None,
            "root_key_ids": root_key_ids,
            "trust_root_key_count": len(root_key_map),
            "root_trust_mode": root_mode,
            "root_config_sha256": root_config_sha256,
            "active_root_key_id": active_root_key_id,
            "signer_root_status": None,
            "signer_root_active": False,
            "signer_root_revoked": False,
            "require_active_root": bool(require_active_root),
            "root_active_key_count": root_active_count,
            "root_previous_key_count": root_previous_count,
            "root_revoked_key_count": root_revoked_count,
            "signature_sha256": None,
            "trust_config_sha256": None,
            "trust_config_expected_sha256": expected_sha,
            "errors": errors,
        }
    validate_witness_set_policy_trust_bundle_trust_config_signature(signature_doc)
    signature_sha256 = monitor._sha256_doc(signature_doc)
    trust_config_sha256 = signature_doc["trust_config_sha256"]
    signer_key_id = signature_doc["signer_key_id"]
    errors = []
    if not root_key_map:
        errors.append(
            "witness set policy trust bundle trust config signature requires "
            "trust root public key"
        )
    digest_matches = trust_config_sha256 == expected_sha
    if not digest_matches:
        errors.append(
            "witness set policy trust bundle trust config signature "
            "trust_config_sha256 does not match trust config"
        )
    entry = root_key_map.get(signer_key_id)
    signer_trusted = False
    signer_root_active = False
    signer_root_revoked = False
    signer_root_status: str | None = None
    signature_valid = False
    root_key_id = None
    if entry is None:
        if root_key_map:
            signer_root_status = "untrusted"
            errors.append(
                "witness set policy trust bundle trust config signature signer "
                f"root key is not trusted: {signer_key_id}"
            )
    else:
        root_key_id = entry["key_id"]
        signer_root_status = entry.get("status", "active")
        signer_trusted = signer_root_status in ("active", "previous_public_only")
        signer_root_active = signer_root_status == "active"
        signer_root_revoked = signer_root_status == "revoked"
        try:
            from cryptography.exceptions import InvalidSignature

            raw = base64.b64decode(signature_doc["signature"], validate=True)
            payload = anchor._canonical_json(
                {k: v for k, v in signature_doc.items() if k != "signature"}
            ).encode("utf-8")
            entry["public_key"].verify(raw, payload)
            signature_valid = True
        except (InvalidSignature, ValueError, TypeError):
            errors.append(
                "witness set policy trust bundle trust config signature invalid"
            )
        except Exception:
            errors.append(
                "witness set policy trust bundle trust config signature invalid"
            )
        if signer_root_revoked:
            reason = entry.get("revocation_reason")
            detail = (
                "witness set policy trust bundle trust config signature signer "
                f"root key revoked: {signer_key_id}"
            )
            if reason:
                detail += f" ({reason})"
            errors.append(detail)
        elif signer_trusted and not signer_root_active and require_active_root:
            errors.append(
                "witness set policy trust bundle trust config signature signer "
                f"root key is not active: {signer_key_id} "
                f"(status {signer_root_status})"
            )
    valid = bool(
        digest_matches
        and signature_valid
        and signer_trusted
        and not signer_root_revoked
        and (not require_active_root or signer_root_active)
        and not errors
    )
    return {
        "configured": True,
        "signature_required": bool(require_signature),
        "valid": valid,
        "signature_valid": signature_valid,
        "trust_config_sha256_matches": digest_matches,
        "signer_key_id": signer_key_id,
        "signer_trusted": signer_trusted,
        "root_key_id": root_key_id,
        "root_key_ids": root_key_ids,
        "trust_root_key_count": len(root_key_map),
        "root_trust_mode": root_mode,
        "root_config_sha256": root_config_sha256,
        "active_root_key_id": active_root_key_id,
        "signer_root_status": signer_root_status,
        "signer_root_active": signer_root_active,
        "signer_root_revoked": signer_root_revoked,
        "require_active_root": bool(require_active_root),
        "root_active_key_count": root_active_count,
        "root_previous_key_count": root_previous_count,
        "root_revoked_key_count": root_revoked_count,
        "signature_sha256": signature_sha256,
        "trust_config_sha256": trust_config_sha256,
        "trust_config_expected_sha256": expected_sha,
        "errors": errors,
    }


def validate_witness_set_policy_state(doc: Any) -> dict[str, Any]:
    """严格校验持久化策略序列状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError("witness set policy state must be a JSON object")
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_STATE_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_STATE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("witness set policy state " + "; ".join(details))
    if doc["state_version"] != WITNESS_SET_POLICY_STATE_VERSION:
        raise ValueError("unsupported witness set policy state_version")
    if doc["state_type"] != WITNESS_SET_POLICY_STATE_TYPE:
        raise ValueError("unsupported witness set policy state_type")
    policy_id = doc["policy_id"]
    if not isinstance(policy_id, str) or not policy_id or len(policy_id) > 256:
        raise ValueError("witness set policy state policy_id must be a non-empty string")
    sequence = doc["policy_sequence"]
    if (
        not isinstance(sequence, int)
        or isinstance(sequence, bool)
        or sequence < 1
    ):
        raise ValueError("witness set policy state policy_sequence must be a positive integer")
    _validate_hex64(doc["policy_sha256"], "witness set policy state policy_sha256")
    _validate_hex64(doc["config_sha256"], "witness set policy state config_sha256")
    _validate_key_id(doc["signer_key_id"], "witness set policy state signer_key_id")
    _validate_iso_utc(doc["updated_at"], "witness set policy state updated_at")
    _validate_hex64(doc["state_sha256"], "witness set policy state state_sha256")
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError("witness set policy state_sha256 mismatch")
    return doc


def _write_witness_set_policy_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_state(doc)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-policy-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_state(
    path: str | Path,
    policy_doc: dict[str, Any],
    policy_report: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
) -> tuple[dict[str, Any], bool]:
    """按策略序列单调推进状态：低序列回滚失败、同序列不同策略分叉失败。"""
    validate_witness_set_policy(policy_doc)
    if not policy_report.get("valid"):
        raise ValueError("cannot persist invalid witness set policy")
    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        if state_path.exists():
            try:
                raw = state_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(f"failed to read witness set policy state: {exc}") from exc
            try:
                existing = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"invalid JSON in witness set policy state: {exc.msg}"
                ) from exc
            validate_witness_set_policy_state(existing)
            current_seq = existing["policy_sequence"]
            new_seq = policy_doc["policy_sequence"]
            if new_seq < current_seq:
                raise ValueError(
                    "witness set policy rollback detected: policy sequence "
                    f"{new_seq} < persisted sequence {current_seq}"
                )
            if new_seq == current_seq:
                if (
                    existing["policy_sha256"] != policy_report["policy_sha256"]
                    or existing["policy_id"] != policy_doc["policy_id"]
                    or existing["config_sha256"] != policy_doc["config_sha256"]
                ):
                    raise ValueError(
                        "witness set policy fork at persisted sequence "
                        f"{current_seq}"
                    )
                return existing, False
        state: dict[str, Any] = {
            "state_version": WITNESS_SET_POLICY_STATE_VERSION,
            "state_type": WITNESS_SET_POLICY_STATE_TYPE,
            "policy_id": policy_doc["policy_id"],
            "policy_sequence": policy_doc["policy_sequence"],
            "policy_sha256": policy_report["policy_sha256"],
            "config_sha256": policy_doc["config_sha256"],
            "signer_key_id": policy_doc["signer_key_id"],
            "updated_at": anchor.utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_state(state)
        _write_witness_set_policy_state(state_path, state)
        return state, True


def validate_witness_set_policy_trust_bundle_state(doc: Any) -> dict[str, Any]:
    """严格校验持久化信任集信封序列状态与 state_sha256 完整性。"""
    if not isinstance(doc, dict):
        raise ValueError(
            "witness set policy trust bundle state must be a JSON object"
        )
    fields = set(doc)
    missing = sorted(WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_FIELDS - fields)
    extra = sorted(fields - WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(
            "witness set policy trust bundle state " + "; ".join(details)
        )
    if doc["state_version"] != WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_VERSION:
        raise ValueError(
            "unsupported witness set policy trust bundle state_version"
        )
    if doc["state_type"] != WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_TYPE:
        raise ValueError("unsupported witness set policy trust bundle state_type")
    bundle_id = doc["bundle_id"]
    if not isinstance(bundle_id, str) or not bundle_id or len(bundle_id) > 256:
        raise ValueError(
            "witness set policy trust bundle state bundle_id must be a non-empty string"
        )
    sequence = doc["bundle_sequence"]
    if not isinstance(sequence, int) or isinstance(sequence, bool) or sequence < 1:
        raise ValueError(
            "witness set policy trust bundle state bundle_sequence must be a positive integer"
        )
    _validate_hex64(
        doc["bundle_sha256"], "witness set policy trust bundle state bundle_sha256"
    )
    _validate_hex64(
        doc["trust_config_sha256"],
        "witness set policy trust bundle state trust_config_sha256",
    )
    _validate_key_id(
        doc["signer_key_id"], "witness set policy trust bundle state signer_key_id"
    )
    _validate_iso_utc(
        doc["updated_at"], "witness set policy trust bundle state updated_at"
    )
    _validate_hex64(
        doc["state_sha256"], "witness set policy trust bundle state state_sha256"
    )
    computed = monitor._sha256_doc(
        {k: v for k, v in doc.items() if k != "state_sha256"}
    )
    if doc["state_sha256"] != computed:
        raise ValueError(
            "witness set policy trust bundle state_sha256 mismatch"
        )
    return doc


def _write_witness_set_policy_trust_bundle_state(
    path: Path, doc: dict[str, Any]
) -> dict[str, Any]:
    validate_witness_set_policy_trust_bundle_state(doc)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        dir=str(path.parent), prefix=".witness-trust-bundle-", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    return doc


def enforce_witness_set_policy_trust_bundle_state(
    path: str | Path,
    bundle_doc: dict[str, Any],
    bundle_report: dict[str, Any],
    *,
    timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
) -> tuple[dict[str, Any], bool]:
    """按信任集信封序列单调推进状态：低序列回滚失败、同序列不同信封分叉失败。"""
    validate_witness_set_policy_trust_bundle(bundle_doc)
    if not bundle_report.get("valid"):
        raise ValueError("cannot persist invalid witness set policy trust bundle")
    state_path = Path(path).expanduser()
    with monitor.state_lock(state_path, timeout=timeout):
        if state_path.exists():
            try:
                raw = state_path.read_text(encoding="utf-8")
            except OSError as exc:
                raise ValueError(
                    f"failed to read witness set policy trust bundle state: {exc}"
                ) from exc
            try:
                existing = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"invalid JSON in witness set policy trust bundle state: {exc.msg}"
                ) from exc
            validate_witness_set_policy_trust_bundle_state(existing)
            current_seq = existing["bundle_sequence"]
            new_seq = bundle_doc["bundle_sequence"]
            if new_seq < current_seq:
                raise ValueError(
                    "witness set policy trust bundle rollback detected: bundle sequence "
                    f"{new_seq} < persisted sequence {current_seq}"
                )
            if new_seq == current_seq:
                if (
                    existing["bundle_sha256"] != bundle_report["bundle_sha256"]
                    or existing["bundle_id"] != bundle_doc["bundle_id"]
                    or existing["trust_config_sha256"]
                    != bundle_doc["trust_config_sha256"]
                ):
                    raise ValueError(
                        "witness set policy trust bundle fork at persisted sequence "
                        f"{current_seq}"
                    )
                return existing, False
        state: dict[str, Any] = {
            "state_version": WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_VERSION,
            "state_type": WITNESS_SET_POLICY_TRUST_BUNDLE_STATE_TYPE,
            "bundle_id": bundle_doc["bundle_id"],
            "bundle_sequence": bundle_doc["bundle_sequence"],
            "bundle_sha256": bundle_report["bundle_sha256"],
            "trust_config_sha256": bundle_doc["trust_config_sha256"],
            "signer_key_id": bundle_doc["signer_key_id"],
            "updated_at": anchor.utc_now(),
        }
        state["state_sha256"] = monitor._sha256_doc(state)
        validate_witness_set_policy_trust_bundle_state(state)
        _write_witness_set_policy_trust_bundle_state(state_path, state)
        return state, True


def _witness_receipt_error_detail(report: dict[str, Any]) -> str:
    return "; ".join(str(item) for item in report.get("errors", [])[:5])


def fetch_checkpoint_witness_receipt_for_spec(
    spec: dict[str, Any],
    receiver_key_id: str,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """按见证配置 GET 最新见证回执并完成结构/签名/身份/接收方密钥绑定校验。"""
    witness_id = spec["witness_id"]
    status, body = _witness_http_request(
        "GET",
        spec["url"],
        token=spec.get("token", ""),
        timeout=spec["timeout"],
    )
    if status == 404:
        if isinstance(body, dict) and body.get("error") == "no checkpoint anchor yet":
            return None, None
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} GET failed with HTTP 404: {body}"
        )
    if status != 200 or not isinstance(body, dict):
        detail = body.get("error") if isinstance(body, dict) else str(body)[:200]
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} GET failed: HTTP {status}: {detail}"
        )
    report = verify_checkpoint_witness_receipt(
        body,
        spec["public_key"],
        spec["witness_key_id"],
        expected_witness_id=witness_id,
        expected_receiver_key_id=receiver_key_id,
    )
    if not report["valid"]:
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} receipt invalid: "
            + _witness_receipt_error_detail(report)
        )
    return body, report


def post_checkpoint_witness_for_spec(
    spec: dict[str, Any],
    checkpoint_doc: dict[str, Any],
    receiver_key_id: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """按见证配置 POST 接收检查点并校验返回回执严格绑定所提交检查点。"""
    witness_id = spec["witness_id"]
    status, body = _witness_http_request(
        "POST",
        spec["url"],
        payload=checkpoint_doc,
        token=spec.get("token", ""),
        timeout=spec["timeout"],
    )
    if status not in (200, 201) or not isinstance(body, dict):
        detail = body.get("error") if isinstance(body, dict) else str(body)[:200]
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} POST failed: HTTP {status}: {detail}"
        )
    report = verify_checkpoint_witness_receipt(
        body,
        spec["public_key"],
        spec["witness_key_id"],
        expected_witness_id=witness_id,
        expected_receiver_key_id=receiver_key_id,
    )
    if not report["valid"]:
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} receipt invalid: "
            + _witness_receipt_error_detail(report)
        )
    anchored_ok = (
        report["checkpoint_sha256"] == checkpoint_doc["checkpoint_sha256"]
        and report["checkpoint_records"] == checkpoint_doc["records"]
        and report["checkpoint_last_seq"] == checkpoint_doc["last_seq"]
        and report["checkpoint_accepted"] == checkpoint_doc["accepted"]
        and report["checkpoint_duplicates"] == checkpoint_doc["duplicates"]
        and report["checkpoint_head_hash"] == checkpoint_doc["head_hash"]
    )
    if not anchored_ok:
        raise CheckpointWitnessError(
            f"checkpoint witness {witness_id} receipt does not match submitted receiver checkpoint"
        )
    return body, report


def initialize_alert_receiver_checkpoint(
    *,
    ledger_path: str | Path,
    checkpoint_path: str | Path,
    receipt_key: Any,
    receipt_key_id: str,
) -> dict[str, Any]:
    """为已存在账本一次性补签检查点；不覆盖与账本不一致的既有检查点。"""
    ledger_state = load_alert_receiver_ledger(ledger_path)
    if not ledger_state["exists"]:
        raise ValueError(
            "cannot initialize checkpoint: monitor alert receiver ledger does not exist"
        )
    checkpoint = Path(checkpoint_path).expanduser()
    receipt_public = receipt_key.public_key()
    if checkpoint.exists():
        existing = inspect_alert_receiver_checkpoint(
            checkpoint, receipt_public, receipt_key_id
        )
        if not existing["valid"]:
            raise ValueError(
                "existing monitor alert receiver checkpoint invalid: "
                + "; ".join(existing["errors"][:5])
            )
        comparison = compare_checkpoint_to_ledger(existing, ledger_state)
        if comparison["exact"]:
            return {
                "status": "unchanged",
                "checkpoint_file": str(checkpoint),
                "records": existing["records"],
                "last_seq": existing["last_seq"],
                "accepted": existing["accepted"],
                "duplicates": existing["duplicates"],
                "head_hash": existing["head_hash"],
                "checkpoint_sha256": existing["checkpoint_sha256"],
                "receiver_key_id": existing["receiver_key_id"],
            }
        if not (comparison["ledger_ahead"] and comparison["prefix_matches"]):
            raise ValueError(
                "existing monitor alert receiver checkpoint does not match ledger: "
                + "; ".join(comparison["mismatches"][:5])
            )
        status = "recovered"
    else:
        status = "initialized"
    doc = build_alert_receiver_checkpoint(
        records=ledger_state["records"],
        last_seq=ledger_state["last_seq"],
        accepted=ledger_state["accepted"],
        duplicates=ledger_state["duplicates"],
        head_hash=ledger_state["head_hash"],
        receipt_key=receipt_key,
        receipt_key_id=receipt_key_id,
        updated_at=anchor.utc_now(),
    )
    _write_checkpoint_file(checkpoint, doc)
    return {
        "status": status,
        "checkpoint_file": str(checkpoint),
        "records": doc["records"],
        "last_seq": doc["last_seq"],
        "accepted": doc["accepted"],
        "duplicates": doc["duplicates"],
        "head_hash": doc["head_hash"],
        "checkpoint_sha256": doc["checkpoint_sha256"],
        "receiver_key_id": doc["receiver_key_id"],
    }


class AlertReceiverApp:
    """可测试的告警接收处理器：解耦 HTTP 传输与验签、幂等、账本逻辑。"""

    def __init__(
        self,
        *,
        public_key: Any,
        public_key_id: str,
        receipt_key: Any,
        receipt_key_id: str,
        ledger_path: str | Path,
        checkpoint_path: str | Path | None = None,
        receipt_dir: str | Path | None = None,
        bearer_token: str = "",
        max_body_bytes: int = DEFAULT_MAX_BODY_BYTES,
        lock_timeout: float = monitor.DEFAULT_LOCK_TIMEOUT,
        witness_url: str = "",
        witness_public_key: Any | None = None,
        witness_key_id: str = "",
        witness_id: str = "",
        witness_token: str = "",
        witness_timeout: float = 5.0,
        witness_bootstrap: bool = False,
        witness_set: dict[str, Any] | None = None,
        witness_quorum: int = 0,
        witness_receipt_dir: str | Path | None = None,
        witness_set_policy: dict[str, Any] | None = None,
        witness_set_policy_public_key: Any | None = None,
        witness_set_policy_public_key_id: str = "",
        witness_set_policy_trust: dict[str, Any] | None = None,
        witness_set_policy_state: str | Path | None = None,
        witness_set_policy_trust_bundle: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_public_key: Any | None = None,
        witness_set_policy_trust_bundle_public_key_id: str = "",
        witness_set_policy_trust_bundle_state: str | Path | None = None,
        witness_set_policy_trust_bundle_trust: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_signature: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_keys: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_config: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state: str | Path | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_signature: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_state: str | Path | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state: str | Path | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature: dict[str, Any] | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state: str | Path | None = None,
        require_witness_set_policy_trust_bundle_trust_signature: bool = False,
        require_active_witness_set_policy_trust_bundle_trust_root: bool = False,
        witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence: int | None = None,
        witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256: str | None = None,
    ) -> None:
        self.public_key = public_key
        self.public_key_id = public_key_id
        self.receipt_key = receipt_key
        self.receipt_key_id = receipt_key_id
        self._receipt_public_key = receipt_key.public_key()
        self.ledger_path = Path(ledger_path).expanduser()
        self.checkpoint_path = (
            Path(checkpoint_path).expanduser()
            if checkpoint_path
            else default_checkpoint_path(self.ledger_path)
        )
        if self.checkpoint_path.resolve() == self.ledger_path.resolve():
            raise ValueError("checkpoint path must differ from ledger path")
        self.receipt_dir = Path(receipt_dir).expanduser() if receipt_dir else None
        self.bearer_token = bearer_token or ""
        if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or max_body_bytes < 1:
            raise ValueError("max_body_bytes must be a positive integer")
        self.max_body_bytes = max_body_bytes
        if lock_timeout <= 0:
            raise ValueError("lock_timeout must be positive")
        self.lock_timeout = float(lock_timeout)
        self.witness_url = (witness_url or "").strip().rstrip("/")
        self.witness_public_key = witness_public_key
        self.witness_key_id = (witness_key_id or "").strip()
        self.witness_id = (witness_id or "").strip()
        self.witness_token = witness_token or ""
        self.witness_bootstrap = bool(witness_bootstrap)
        self.witness_set = witness_set
        self.witness_specs: list[dict[str, Any]] = []
        self.witness_quorum = 0
        self.witness_total = 0
        self.witness_receipt_dir = (
            Path(witness_receipt_dir).expanduser() if witness_receipt_dir else None
        )
        if witness_set is not None:
            if self.witness_url or witness_public_key is not None or self.witness_id or self.witness_key_id:
                raise ValueError(
                    "witness_set cannot be combined with legacy single-witness arguments"
                )
            if not isinstance(witness_set, dict):
                raise ValueError("witness_set must be a dict from load_checkpoint_witness_set_config")
            specs = witness_set.get("witnesses")
            quorum = witness_set.get("quorum", witness_quorum)
            if not isinstance(specs, list) or len(specs) < 2:
                raise ValueError("witness_set requires at least 2 witnesses")
            if (
                not isinstance(quorum, int)
                or isinstance(quorum, bool)
                or quorum < 1
                or quorum > len(specs)
                or quorum * 2 <= len(specs)
            ):
                raise ValueError(
                    "witness_set quorum must be a strict majority of witnesses"
                )
            for spec in specs:
                if not isinstance(spec, dict):
                    raise ValueError("witness_set entries must be dicts")
                for key in ("witness_id", "url", "public_key", "witness_key_id", "timeout"):
                    if key not in spec:
                        raise ValueError(f"witness_set entry missing {key}")
            self.witness_specs = list(specs)
            self.witness_quorum = int(quorum)
            self.witness_total = len(specs)
        elif self.witness_url:
            if witness_public_key is None or not self.witness_key_id or not self.witness_id:
                raise ValueError(
                    "witness_url requires witness_public_key, witness_key_id and witness_id"
                )
            if self.witness_receipt_dir is not None:
                raise ValueError("witness_receipt_dir requires witness_set")
        elif witness_public_key is not None or self.witness_id or self.witness_key_id:
            raise ValueError("witness_public_key/witness_id require witness_url")
        elif self.witness_receipt_dir is not None:
            raise ValueError("witness_receipt_dir requires witness_set")
        if witness_timeout <= 0:
            raise ValueError("witness_timeout must be positive")
        self.witness_timeout = float(witness_timeout)
        self.witness_set_policy_summary: dict[str, Any] = {
            "configured": False,
            "valid": False,
        }
        self.witness_set_policy_trust_bundle_summary: dict[str, Any] = {
            "configured": False,
            "valid": False,
        }
        anchor_min_sequence_pin = witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence
        if anchor_min_sequence_pin is not None and (
            not isinstance(anchor_min_sequence_pin, int)
            or isinstance(anchor_min_sequence_pin, bool)
            or anchor_min_sequence_pin < 1
        ):
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence "
                "must be a positive integer"
            )
        anchor_expect_sha256_pin = witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256
        if anchor_expect_sha256_pin is not None:
            anchor_expect_sha256_pin = _validate_hex64(
                anchor_expect_sha256_pin,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256",
            )
        if (
            anchor_min_sequence_pin is not None
            or anchor_expect_sha256_pin is not None
        ) and witness_set_policy_trust_bundle_trust_root_state_anchor is None:
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence/"
                "expect_sha256 require witness_set_policy_trust_bundle_trust_root_state_anchor"
            )
        anchor_pin_policy = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy
        )
        anchor_pin_policy_signature = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature
        )
        anchor_pin_policy_state = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state
        )
        if anchor_pin_policy_signature is not None and anchor_pin_policy is None:
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature "
                "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy"
            )
        if anchor_pin_policy_state is not None and anchor_pin_policy is None:
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state "
                "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy"
            )
        if anchor_pin_policy is not None:
            validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                anchor_pin_policy
            )
            if anchor_pin_policy_signature is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature"
                )
            if anchor_pin_policy_state is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state"
                )
            if witness_set_policy_trust_bundle_trust_root_state_anchor is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor"
                )
            if witness_set_policy_trust_bundle_trust_root_state_anchor_state is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor_state"
                )
            if (
                anchor_min_sequence_pin is not None
                and anchor_min_sequence_pin != anchor_pin_policy["anchor_min_sequence"]
            ):
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence "
                    "conflicts with anchor pin policy anchor_min_sequence"
                )
            if (
                anchor_expect_sha256_pin is not None
                and anchor_expect_sha256_pin != anchor_pin_policy["anchor_expect_sha256"]
            ):
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256 "
                    "conflicts with anchor pin policy anchor_expect_sha256"
                )
            effective_anchor_min_sequence_pin = anchor_pin_policy["anchor_min_sequence"]
            effective_anchor_expect_sha256_pin = anchor_pin_policy["anchor_expect_sha256"]
        else:
            effective_anchor_min_sequence_pin = anchor_min_sequence_pin
            effective_anchor_expect_sha256_pin = anchor_expect_sha256_pin
        anchor_pin_policy_state_anchor = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
        )
        anchor_pin_policy_state_anchor_signature = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
        )
        anchor_pin_policy_state_anchor_state = (
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
        )
        if (
            anchor_pin_policy_state_anchor_state is not None
            and anchor_pin_policy_state_anchor is None
        ):
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state "
                "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor"
            )
        if (
            anchor_pin_policy_state_anchor_signature is not None
            and anchor_pin_policy_state_anchor is None
        ):
            raise ValueError(
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature "
                "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor"
            )
        if anchor_pin_policy_state_anchor is not None:
            validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
                anchor_pin_policy_state_anchor
            )
            if anchor_pin_policy is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy"
                )
            if anchor_pin_policy_state_anchor_signature is None:
                raise ValueError(
                    "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor "
                    "requires witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature"
                )
        if witness_set_policy is not None:
            if not self.witness_specs:
                raise ValueError("witness_set_policy requires witness_set")
            if witness_set_policy_trust is not None and (
                witness_set_policy_public_key is not None
                or witness_set_policy_public_key_id
            ):
                raise ValueError(
                    "witness_set_policy_trust cannot be combined with "
                    "witness_set_policy_public_key"
                )
            if witness_set_policy_trust is None and (
                witness_set_policy_public_key is None
                or not witness_set_policy_public_key_id
            ):
                raise ValueError(
                    "witness_set_policy requires witness_set_policy_public_key "
                    "and witness_set_policy_public_key_id"
                )
            config_sha256 = (
                witness_set.get("config_sha256")
                if isinstance(witness_set, dict)
                else None
            )
            if not isinstance(config_sha256, str):
                raise ValueError(
                    "witness_set with policy requires config_sha256 from "
                    "load_checkpoint_witness_set_config"
                )
            trust_bundle_report: dict[str, Any] | None = None
            trust_config_signature_report: dict[str, Any] | None = None
            root_state_doc: dict[str, Any] | None = None
            root_state_updated = False
            root_state_anchor_report: dict[str, Any] | None = None
            root_state_anchor_pin_report: dict[str, Any] | None = None
            root_state_anchor_pin_policy_report: dict[str, Any] | None = None
            root_state_anchor_pin_policy_state_anchor_report: dict[str, Any] | None = None
            anchor_pin_policy_state_doc: dict[str, Any] | None = None
            anchor_pin_policy_state_updated = False
            anchor_pin_policy_state_transition: str | None = None
            anchor_pin_policy_state_anchor_state_doc: dict[str, Any] | None = None
            anchor_pin_policy_state_anchor_state_updated = False
            anchor_pin_policy_state_anchor_state_transition: str | None = None
            anchor_state_doc: dict[str, Any] | None = None
            anchor_state_updated = False
            anchor_state_transition: str | None = None
            if (
                witness_set_policy_trust_bundle_trust_signature is not None
                or witness_set_policy_trust_bundle_trust_root_keys is not None
                or witness_set_policy_trust_bundle_trust_root_config is not None
                or witness_set_policy_trust_bundle_trust_root_state is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_signature is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_state is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature is not None
                or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state is not None
                or require_witness_set_policy_trust_bundle_trust_signature
                or require_active_witness_set_policy_trust_bundle_trust_root
                or anchor_min_sequence_pin is not None
                or anchor_expect_sha256_pin is not None
            ):
                if (
                    witness_set_policy_trust_bundle_trust_root_state is not None
                    and witness_set_policy_trust_bundle_trust_root_config is None
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust_root_state requires "
                        "witness_set_policy_trust_bundle_trust_root_config"
                    )
                if (
                    witness_set_policy_trust_bundle_trust_root_state_anchor is not None
                    and (
                        witness_set_policy_trust_bundle_trust_root_config is None
                        or witness_set_policy_trust_bundle_trust_root_state is None
                    )
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust_root_state_anchor "
                        "requires witness_set_policy_trust_bundle_trust_root_config "
                        "and witness_set_policy_trust_bundle_trust_root_state"
                    )
                if (
                    witness_set_policy_trust_bundle_trust_root_state_anchor_signature
                    is not None
                    and witness_set_policy_trust_bundle_trust_root_state_anchor is None
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust_root_state_anchor_signature "
                        "requires witness_set_policy_trust_bundle_trust_root_state_anchor"
                    )
                if (
                    witness_set_policy_trust_bundle_trust_root_state_anchor_state
                    is not None
                    and witness_set_policy_trust_bundle_trust_root_state_anchor is None
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust_root_state_anchor_state "
                        "requires witness_set_policy_trust_bundle_trust_root_state_anchor"
                    )
                if (
                    witness_set_policy_trust_bundle is None
                    or witness_set_policy_trust_bundle_trust is None
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust_signature/root_keys/"
                        "root_config/root_state/require_signed_trust_config/"
                        "require_active_trust_root require "
                        "witness_set_policy_trust_bundle and "
                        "witness_set_policy_trust_bundle_trust"
                    )
            if witness_set_policy_trust_bundle is not None:
                effective_require_active_root = bool(
                    require_active_witness_set_policy_trust_bundle_trust_root
                    or (
                        anchor_pin_policy is not None
                        and anchor_pin_policy["require_active_root"]
                    )
                )
                if witness_set_policy_trust is None:
                    raise ValueError(
                        "witness_set_policy_trust_bundle requires "
                        "witness_set_policy_trust"
                    )
                if witness_set_policy_trust_bundle_trust is not None and (
                    witness_set_policy_trust_bundle_public_key is not None
                    or witness_set_policy_trust_bundle_public_key_id
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle_trust cannot be combined "
                        "with witness_set_policy_trust_bundle_public_key"
                    )
                if witness_set_policy_trust_bundle_trust is None and (
                    witness_set_policy_trust_bundle_public_key is None
                    or not witness_set_policy_trust_bundle_public_key_id
                ):
                    raise ValueError(
                        "witness_set_policy_trust_bundle requires "
                        "witness_set_policy_trust_bundle_public_key and "
                        "witness_set_policy_trust_bundle_public_key_id or "
                        "witness_set_policy_trust_bundle_trust"
                    )
                if witness_set_policy_trust_bundle_trust is not None:
                    if (
                        witness_set_policy_trust_bundle_trust_root_config is not None
                        and witness_set_policy_trust_bundle_trust_root_keys is not None
                    ):
                        raise ValueError(
                            "witness_set_policy_trust_bundle_trust_root_config "
                            "cannot be combined with "
                            "witness_set_policy_trust_bundle_trust_root_keys"
                        )
                    if (
                        witness_set_policy_trust_bundle_trust_root_config is not None
                        and witness_set_policy_trust_bundle_trust_signature is None
                    ):
                        raise ValueError(
                            "witness_set_policy_trust_bundle_trust_root_config "
                            "requires "
                            "witness_set_policy_trust_bundle_trust_signature"
                        )
                    if (
                        require_active_witness_set_policy_trust_bundle_trust_root
                        and witness_set_policy_trust_bundle_trust_root_keys is None
                        and witness_set_policy_trust_bundle_trust_root_config is None
                    ):
                        raise ValueError(
                            "require_active_witness_set_policy_trust_bundle_trust_root "
                            "requires "
                            "witness_set_policy_trust_bundle_trust_root_config or "
                            "witness_set_policy_trust_bundle_trust_root_keys"
                        )
                    effective_trust_root_keys = (
                        witness_set_policy_trust_bundle_trust_root_config
                        if witness_set_policy_trust_bundle_trust_root_config is not None
                        else witness_set_policy_trust_bundle_trust_root_keys
                    )
                    trust_config_signature_report = (
                        verify_witness_set_policy_trust_bundle_trust_config_signature(
                            witness_set_policy_trust_bundle_trust,
                            witness_set_policy_trust_bundle_trust_signature,
                            effective_trust_root_keys,
                            require_signature=(
                                require_witness_set_policy_trust_bundle_trust_signature
                            ),
                            require_active_root=effective_require_active_root,
                        )
                    )
                    if not trust_config_signature_report["valid"]:
                        raise ValueError(
                            "witness set policy trust bundle trust config "
                            "signature invalid: "
                            + "; ".join(
                                trust_config_signature_report["errors"][:5]
                            )
                        )
                    trust_bundle_report = (
                        verify_witness_set_policy_trust_bundle_against_trust(
                            witness_set_policy_trust_bundle,
                            witness_set_policy_trust_bundle_trust,
                            expected_trust_config_sha256=witness_set_policy_trust[
                                "config_sha256"
                            ],
                            require_active=True,
                        )
                    )
                else:
                    trust_bundle_report = verify_witness_set_policy_trust_bundle(
                        witness_set_policy_trust_bundle,
                        witness_set_policy_trust_bundle_public_key,
                        witness_set_policy_trust_bundle_public_key_id,
                        expected_trust_config_sha256=witness_set_policy_trust[
                            "config_sha256"
                        ],
                    )
                if not trust_bundle_report["valid"]:
                    raise ValueError(
                        "witness set policy trust bundle invalid: "
                        + "; ".join(trust_bundle_report["errors"][:5])
                    )
                if witness_set_policy_trust_bundle_trust_root_state_anchor is not None:
                    validate_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                        witness_set_policy_trust_bundle_trust_root_state_anchor
                    )
                    if (
                        witness_set_policy_trust_bundle_trust_root_state_anchor_signature
                        is None
                    ):
                        raise ValueError(
                            "witness_set_policy_trust_bundle_trust_root_state_anchor "
                            "requires witness_set_policy_trust_bundle_trust_root_state_anchor_signature"
                        )
                    root_state_anchor_report = (
                        verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
                            witness_set_policy_trust_bundle_trust_root_state_anchor,
                            witness_set_policy_trust_bundle_trust_root_state_anchor_signature,
                            witness_set_policy_trust_bundle_trust_root_config,
                            require_active_root=effective_require_active_root,
                        )
                    )
                    if not root_state_anchor_report["valid"]:
                        raise ValueError(
                            "witness set policy trust bundle trust root config "
                            "state anchor signature invalid: "
                            + "; ".join(root_state_anchor_report["errors"][:5])
                        )
                    if anchor_pin_policy is not None:
                        root_state_anchor_pin_policy_report = (
                            verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
                                anchor_pin_policy,
                                anchor_pin_policy_signature,
                                witness_set_policy_trust_bundle_trust_root_config,
                                require_active_root=effective_require_active_root,
                            )
                        )
                        if not root_state_anchor_pin_policy_report["valid"]:
                            raise ValueError(
                                "witness set policy trust bundle trust root config "
                                "state anchor pin policy signature invalid: "
                                + "; ".join(
                                    root_state_anchor_pin_policy_report["errors"][:5]
                                )
                            )
                        if anchor_pin_policy_state_anchor is not None:
                            root_state_anchor_pin_policy_state_anchor_report = (
                                verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
                                    anchor_pin_policy_state_anchor,
                                    anchor_pin_policy_state_anchor_signature,
                                    witness_set_policy_trust_bundle_trust_root_config,
                                    require_active_root=effective_require_active_root,
                                )
                            )
                            if not root_state_anchor_pin_policy_state_anchor_report["valid"]:
                                raise ValueError(
                                    "witness set policy trust bundle trust root config "
                                    "state anchor pin policy state anchor signature invalid: "
                                    + "; ".join(
                                        root_state_anchor_pin_policy_state_anchor_report[
                                            "errors"
                                        ][:5]
                                    )
                                )
                        pre_pin_policy_state_path = Path(
                            anchor_pin_policy_state
                        ).expanduser()
                        pre_pin_policy_state = (
                            load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                                pre_pin_policy_state_path
                            )
                            if pre_pin_policy_state_path.exists()
                            else None
                        )
                        pre_pin_policy_transition = (
                            verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_transition(
                                anchor_pin_policy,
                                pre_pin_policy_state,
                                require_state=True,
                                anchor=anchor_pin_policy_state_anchor,
                            )
                        )
                        if not pre_pin_policy_transition["valid"]:
                            raise ValueError(
                                "witness set policy trust bundle trust root config "
                                "state anchor pin policy state invalid: "
                                + "; ".join(
                                    pre_pin_policy_transition["errors"][:5]
                                )
                            )
                        if anchor_pin_policy_state_anchor_state is not None:
                            pre_pin_policy_state_anchor_state_path = Path(
                                anchor_pin_policy_state_anchor_state
                            ).expanduser()
                            pre_pin_policy_state_anchor_state_doc = (
                                load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
                                    pre_pin_policy_state_anchor_state_path
                                )
                                if pre_pin_policy_state_anchor_state_path.exists()
                                else None
                            )
                            pre_pin_policy_state_anchor_transition = (
                                verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_transition(
                                    anchor_pin_policy_state_anchor,
                                    pre_pin_policy_state_anchor_state_doc,
                                    require_state=True,
                                )
                            )
                            if not pre_pin_policy_state_anchor_transition["valid"]:
                                raise ValueError(
                                    "witness set policy trust bundle trust root config "
                                    "state anchor pin policy state anchor state invalid: "
                                    + "; ".join(
                                        pre_pin_policy_state_anchor_transition[
                                            "errors"
                                        ][:5]
                                    )
                                )
                    if (
                        effective_anchor_min_sequence_pin is not None
                        or effective_anchor_expect_sha256_pin is not None
                    ):
                        root_state_anchor_pin_report = (
                            verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin(
                                witness_set_policy_trust_bundle_trust_root_state_anchor,
                                min_sequence=effective_anchor_min_sequence_pin,
                                expect_sha256=effective_anchor_expect_sha256_pin,
                            )
                        )
                        if not root_state_anchor_pin_report["valid"]:
                            raise ValueError(
                                "witness set policy trust bundle trust root config "
                                "state anchor pin invalid: "
                                + "; ".join(root_state_anchor_pin_report["errors"][:5])
                            )
                    if (
                        witness_set_policy_trust_bundle_trust_root_state_anchor_state
                        is not None
                    ):
                        pre_anchor_state_path = Path(
                            witness_set_policy_trust_bundle_trust_root_state_anchor_state
                        ).expanduser()
                        pre_anchor_state = (
                            load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                                pre_anchor_state_path
                            )
                            if pre_anchor_state_path.exists()
                            else None
                        )
                        pre_anchor_transition = (
                            verify_witness_set_policy_trust_bundle_trust_root_config_state_anchor_transition(
                                witness_set_policy_trust_bundle_trust_root_state_anchor,
                                pre_anchor_state,
                                require_state=True,
                            )
                        )
                        if not pre_anchor_transition["valid"]:
                            raise ValueError(
                                "witness set policy trust bundle trust root config "
                                "state anchor state invalid: "
                                + "; ".join(pre_anchor_transition["errors"][:5])
                            )
                if witness_set_policy_trust_bundle_trust_root_state is not None:
                    pre_root_state_path = Path(
                        witness_set_policy_trust_bundle_trust_root_state
                    ).expanduser()
                    pre_root_state = (
                        load_witness_set_policy_trust_bundle_trust_root_config_state(
                            pre_root_state_path
                        )
                        if pre_root_state_path.exists()
                        else None
                    )
                    pre_root_transition = (
                        verify_witness_set_policy_trust_bundle_trust_root_config_transition(
                            witness_set_policy_trust_bundle_trust_root_config,
                            pre_root_state,
                            anchor=witness_set_policy_trust_bundle_trust_root_state_anchor,
                        )
                    )
                    if not pre_root_transition["valid"]:
                        raise ValueError(
                            "witness set policy trust bundle trust root config "
                            "state invalid: "
                            + "; ".join(pre_root_transition["errors"][:5])
                        )
            elif (
                witness_set_policy_trust_bundle_public_key is not None
                or witness_set_policy_trust_bundle_public_key_id
                or witness_set_policy_trust_bundle_state is not None
                or witness_set_policy_trust_bundle_trust is not None
            ):
                raise ValueError(
                    "witness_set_policy_trust_bundle_public_key/key_id/state/trust "
                    "require witness_set_policy_trust_bundle"
                )
            if witness_set_policy_trust is not None:
                policy_report = verify_witness_set_policy_against_trust(
                    witness_set_policy,
                    witness_set_policy_trust,
                    expected_config_sha256=config_sha256,
                    require_active=True,
                )
            else:
                policy_report = verify_witness_set_policy(
                    witness_set_policy,
                    witness_set_policy_public_key,
                    witness_set_policy_public_key_id,
                    expected_config_sha256=config_sha256,
                )
            if not policy_report["valid"]:
                raise ValueError(
                    "witness set policy invalid: "
                    + "; ".join(policy_report["errors"][:5])
                )
            policy_state_path = (
                Path(witness_set_policy_state).expanduser()
                if witness_set_policy_state is not None
                else Path(str(self.ledger_path) + ".witness-set-policy-state.json")
            )
            policy_state_doc, policy_state_updated = enforce_witness_set_policy_state(
                policy_state_path,
                witness_set_policy,
                policy_report,
                timeout=self.lock_timeout,
            )
            trust_mode = "trust_config" if witness_set_policy_trust is not None else "single_key"
            self.witness_set_policy_summary = {
                "configured": True,
                "valid": True,
                "policy_id": policy_report["policy_id"],
                "policy_sequence": policy_report["policy_sequence"],
                "policy_sha256": policy_report["policy_sha256"],
                "config_sha256": policy_report["config_sha256"],
                "signer_key_id": policy_report["signer_key_id"],
                "issued_at": policy_report["issued_at"],
                "signature_valid": True,
                "signer_key_id_matches": True,
                "config_sha256_matches": True,
                "trust_mode": trust_mode,
                "active_key_id": (
                    witness_set_policy_trust["active_key_id"]
                    if witness_set_policy_trust is not None
                    else policy_report["signer_key_id"]
                ),
                "trust_config_sha256": (
                    witness_set_policy_trust.get("config_sha256")
                    if witness_set_policy_trust is not None
                    else None
                ),
                "trusted_key_count": (
                    witness_set_policy_trust.get("trusted_key_count", len(witness_set_policy_trust.get("keys", {})))
                    if witness_set_policy_trust is not None
                    else 1
                ),
                "previous_key_count": (
                    witness_set_policy_trust.get("previous_key_count", 0)
                    if witness_set_policy_trust is not None
                    else 0
                ),
                "revoked_key_count": (
                    witness_set_policy_trust.get("revoked_key_count", 0)
                    if witness_set_policy_trust is not None
                    else 0
                ),
                "signer_status": policy_report.get("signer_status", "active"),
                "state_file": str(policy_state_path),
                "state_sequence": policy_state_doc["policy_sequence"],
                "state_sha256": policy_state_doc["state_sha256"],
                "state_updated": bool(policy_state_updated),
            }
            if (
                witness_set_policy_trust_bundle is not None
                and trust_bundle_report is not None
            ):
                bundle_state_path = (
                    Path(witness_set_policy_trust_bundle_state).expanduser()
                    if witness_set_policy_trust_bundle_state is not None
                    else Path(
                        str(self.ledger_path)
                        + ".witness-set-policy-trust-bundle-state.json"
                    )
                )
                bundle_state_doc, bundle_state_updated = (
                    enforce_witness_set_policy_trust_bundle_state(
                        bundle_state_path,
                        witness_set_policy_trust_bundle,
                        trust_bundle_report,
                        timeout=self.lock_timeout,
                    )
                )
                root_state_path: Path | None = None
                root_state_transition = "unchained"
                if (
                    witness_set_policy_trust_bundle_trust_root_config is not None
                    and witness_set_policy_trust_bundle_trust_root_config.get(
                        "chained"
                    )
                ):
                    root_state_transition = "unverified"
                if witness_set_policy_trust_bundle_trust_root_state is not None:
                    root_state_path = Path(
                        witness_set_policy_trust_bundle_trust_root_state
                    ).expanduser()
                    root_state_doc, root_state_updated = (
                        enforce_witness_set_policy_trust_bundle_trust_root_config_state(
                            root_state_path,
                            witness_set_policy_trust_bundle_trust_root_config,
                            timeout=self.lock_timeout,
                            anchor=witness_set_policy_trust_bundle_trust_root_state_anchor,
                        )
                    )
                    root_state_transition = (
                        "initial"
                        if root_state_updated
                        and root_state_doc["root_config_sequence"] == 1
                        else ("advance" if root_state_updated else "idempotent")
                    )
                anchor_state_path: Path | None = None
                if (
                    witness_set_policy_trust_bundle_trust_root_state_anchor_state
                    is not None
                ):
                    anchor_state_path = Path(
                        witness_set_policy_trust_bundle_trust_root_state_anchor_state
                    ).expanduser()
                    anchor_state_doc, anchor_state_updated = (
                        enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_state(
                            anchor_state_path,
                            witness_set_policy_trust_bundle_trust_root_state_anchor,
                            timeout=self.lock_timeout,
                            require_state=True,
                        )
                    )
                    anchor_state_transition = (
                        "initial"
                        if anchor_state_updated
                        and anchor_state_doc["anchor_sequence"] == 1
                        else ("advance" if anchor_state_updated else "idempotent")
                    )
                anchor_pin_policy_state_path: Path | None = None
                if anchor_pin_policy is not None:
                    anchor_pin_policy_state_path = Path(
                        anchor_pin_policy_state
                    ).expanduser()
                    (
                        anchor_pin_policy_state_doc,
                        anchor_pin_policy_state_updated,
                    ) = enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state(
                        anchor_pin_policy_state_path,
                        anchor_pin_policy,
                        timeout=self.lock_timeout,
                        require_state=True,
                        anchor=anchor_pin_policy_state_anchor,
                    )
                    anchor_pin_policy_state_transition = (
                        "initial"
                        if anchor_pin_policy_state_updated
                        and anchor_pin_policy_state_doc["pin_policy_sequence"] == 1
                        else (
                            "advance"
                            if anchor_pin_policy_state_updated
                            else "idempotent"
                        )
                    )
                anchor_pin_policy_state_anchor_state_path: Path | None = None
                if anchor_pin_policy_state_anchor_state is not None:
                    anchor_pin_policy_state_anchor_state_path = Path(
                        anchor_pin_policy_state_anchor_state
                    ).expanduser()
                    (
                        anchor_pin_policy_state_anchor_state_doc,
                        anchor_pin_policy_state_anchor_state_updated,
                    ) = enforce_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_state(
                        anchor_pin_policy_state_anchor_state_path,
                        anchor_pin_policy_state_anchor,
                        timeout=self.lock_timeout,
                        require_state=True,
                    )
                    anchor_pin_policy_state_anchor_state_transition = (
                        "initial"
                        if anchor_pin_policy_state_anchor_state_updated
                        and anchor_pin_policy_state_anchor_state_doc["anchor_sequence"]
                        == 1
                        else (
                            "advance"
                            if anchor_pin_policy_state_anchor_state_updated
                            else "idempotent"
                        )
                    )
                self.witness_set_policy_trust_bundle_summary = {
                    "configured": True,
                    "valid": True,
                    "bundle_id": trust_bundle_report["bundle_id"],
                    "bundle_sequence": trust_bundle_report["bundle_sequence"],
                    "bundle_sha256": trust_bundle_report["bundle_sha256"],
                    "trust_config_sha256": trust_bundle_report[
                        "trust_config_sha256"
                    ],
                    "signer_key_id": trust_bundle_report["signer_key_id"],
                    "issued_at": trust_bundle_report["issued_at"],
                    "signature_valid": True,
                    "signer_key_id_matches": True,
                    "trust_config_sha256_matches": True,
                    "trust_mode": trust_bundle_report.get(
                        "trust_mode", "single_key"
                    ),
                    "signer_trust_config_sha256": trust_bundle_report.get(
                        "signer_trust_config_sha256"
                    ),
                    "active_key_id": trust_bundle_report.get(
                        "active_key_id", trust_bundle_report["signer_key_id"]
                    ),
                    "trusted_key_count": (
                        witness_set_policy_trust_bundle_trust.get(
                            "trusted_key_count",
                            len(witness_set_policy_trust_bundle_trust.get("keys", {})),
                        )
                        if witness_set_policy_trust_bundle_trust is not None
                        else 1
                    ),
                    "previous_key_count": (
                        witness_set_policy_trust_bundle_trust.get(
                            "previous_key_count", 0
                        )
                        if witness_set_policy_trust_bundle_trust is not None
                        else 0
                    ),
                    "revoked_key_count": (
                        witness_set_policy_trust_bundle_trust.get(
                            "revoked_key_count", 0
                        )
                        if witness_set_policy_trust_bundle_trust is not None
                        else 0
                    ),
                    "signer_status": trust_bundle_report.get(
                        "signer_status", "active"
                    ),
                    "state_file": str(bundle_state_path),
                    "state_sequence": bundle_state_doc["bundle_sequence"],
                    "state_sha256": bundle_state_doc["state_sha256"],
                    "state_updated": bool(bundle_state_updated),
                    "trust_config_signature_configured": bool(
                        (trust_config_signature_report or {}).get("configured", False)
                    ),
                    "trust_config_signature_required": bool(
                        (trust_config_signature_report or {}).get(
                            "signature_required", False
                        )
                    ),
                    "trust_config_signature_valid": (
                        trust_config_signature_report.get("signature_valid")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_config_signature_trusted": bool(
                        (trust_config_signature_report or {}).get(
                            "signer_trusted", False
                        )
                    ),
                    "trust_config_signer_key_id": (
                        trust_config_signature_report.get("signer_key_id")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_config_signature_sha256": (
                        trust_config_signature_report.get("signature_sha256")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_config_signature_trust_config_sha256_matches": (
                        trust_config_signature_report.get(
                            "trust_config_sha256_matches"
                        )
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_root_trust_mode": (
                        trust_config_signature_report.get("root_trust_mode", "none")
                        if trust_config_signature_report is not None
                        else "none"
                    ),
                    "trust_root_config_sha256": (
                        trust_config_signature_report.get("root_config_sha256")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "active_trust_root_key_id": (
                        trust_config_signature_report.get("active_root_key_id")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_root_status": (
                        trust_config_signature_report.get("signer_root_status")
                        if trust_config_signature_report is not None
                        else None
                    ),
                    "trust_root_signer_active": bool(
                        (trust_config_signature_report or {}).get(
                            "signer_root_active", False
                        )
                    ),
                    "require_active_trust_root": bool(
                        (trust_config_signature_report or {}).get(
                            "require_active_root", False
                        )
                    ),
                    "trust_root_active_key_count": int(
                        (trust_config_signature_report or {}).get(
                            "root_active_key_count", 0
                        )
                    ),
                    "trust_root_previous_key_count": int(
                        (trust_config_signature_report or {}).get(
                            "root_previous_key_count", 0
                        )
                    ),
                    "trust_root_revoked_key_count": int(
                        (trust_config_signature_report or {}).get(
                            "root_revoked_key_count", 0
                        )
                    ),
                    "trust_root_key_count": len(
                        (trust_config_signature_report or {}).get(
                            "root_key_ids", []
                        )
                    ),
                    "trust_root_key_ids": (
                        trust_config_signature_report or {}
                    ).get("root_key_ids", []),
                    "trust_root_config_chained": bool(
                        (
                            witness_set_policy_trust_bundle_trust_root_config
                            or {}
                        ).get("chained", False)
                    ),
                    "trust_root_config_sequence": int(
                        (
                            witness_set_policy_trust_bundle_trust_root_config
                            or {}
                        ).get("config_sequence", 0)
                    ),
                    "trust_root_config_previous_sha256": (
                        witness_set_policy_trust_bundle_trust_root_config
                        or {}
                    ).get("previous_config_sha256"),
                    "trust_root_state_configured": (
                        witness_set_policy_trust_bundle_trust_root_state is not None
                    ),
                    "trust_root_state_file": (
                        str(root_state_path) if root_state_path is not None else None
                    ),
                    "trust_root_state_sequence": (
                        root_state_doc["root_config_sequence"]
                        if root_state_doc is not None
                        else None
                    ),
                    "trust_root_state_sha256": (
                        root_state_doc["state_sha256"]
                        if root_state_doc is not None
                        else None
                    ),
                    "trust_root_state_updated": bool(root_state_updated),
                    "trust_root_config_transition": root_state_transition,
                    "trust_root_state_anchor_configured": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                    ),
                    "trust_root_state_anchor_min_sequence": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor[
                            "min_root_config_sequence"
                        ]
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_root_config_sha256": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor[
                            "root_config_sha256"
                        ]
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_active_key_id": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor[
                            "active_key_id"
                        ]
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_sha256": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor[
                            "anchor_sha256"
                        ]
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_updated_at": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor[
                            "updated_at"
                        ]
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_signer_key_id": (
                        root_state_anchor_report.get("signer_key_id")
                        if root_state_anchor_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_signer_root_status": (
                        root_state_anchor_report.get("signer_root_status")
                        if root_state_anchor_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_signer_root_active": bool(
                        (root_state_anchor_report or {}).get(
                            "signer_root_active", False
                        )
                    ),
                    "trust_root_state_anchor_signature_valid": (
                        root_state_anchor_report.get("signature_valid")
                        if root_state_anchor_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_signature_sha256": (
                        root_state_anchor_report.get("signature_sha256")
                        if root_state_anchor_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_valid": bool(
                        (root_state_anchor_report or {}).get("valid", False)
                    ),
                    "trust_root_state_anchor_chained": bool(
                        witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        and "anchor_sequence"
                        in witness_set_policy_trust_bundle_trust_root_state_anchor
                    ),
                    "trust_root_state_anchor_sequence": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor.get(
                            "anchor_sequence"
                        )
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_previous_sha256": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor.get(
                            "previous_anchor_sha256"
                        )
                        if witness_set_policy_trust_bundle_trust_root_state_anchor
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_state_configured": (
                        witness_set_policy_trust_bundle_trust_root_state_anchor_state
                        is not None
                    ),
                    "trust_root_state_anchor_state_file": (
                        str(anchor_state_path)
                        if anchor_state_path is not None
                        else None
                    ),
                    "trust_root_state_anchor_state_sequence": (
                        anchor_state_doc["anchor_sequence"]
                        if anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_state_min_sequence": (
                        anchor_state_doc["min_root_config_sequence"]
                        if anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_state_sha256": (
                        anchor_state_doc["state_sha256"]
                        if anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_state_updated": bool(
                        anchor_state_updated
                    ),
                    "trust_root_state_anchor_state_transition": (
                        anchor_state_transition
                    ),
                    "trust_root_state_anchor_min_sequence_pin": effective_anchor_min_sequence_pin,
                    "trust_root_state_anchor_expect_sha256_pin": effective_anchor_expect_sha256_pin,
                    "trust_root_state_anchor_pin_configured": bool(
                        (root_state_anchor_pin_report or {}).get("configured", False)
                    ),
                    "trust_root_state_anchor_pin_valid": bool(
                        (root_state_anchor_pin_report or {}).get("valid", False)
                    ),
                    "trust_root_state_anchor_pin_min_sequence_satisfied": (
                        root_state_anchor_pin_report.get("min_sequence_satisfied")
                        if root_state_anchor_pin_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_sha256_matches": (
                        root_state_anchor_pin_report.get("sha256_matches")
                        if root_state_anchor_pin_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_report": root_state_anchor_pin_report,
                    "trust_root_state_anchor_pin_policy_configured": (
                        anchor_pin_policy is not None
                    ),
                    "trust_root_state_anchor_pin_policy_valid": bool(
                        (root_state_anchor_pin_policy_report or {}).get("valid", False)
                    ),
                    "trust_root_state_anchor_pin_policy_signer_key_id": (
                        root_state_anchor_pin_policy_report.get("signer_key_id")
                        if root_state_anchor_pin_policy_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_signer_root_status": (
                        root_state_anchor_pin_policy_report.get("signer_root_status")
                        if root_state_anchor_pin_policy_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_signer_root_active": bool(
                        (root_state_anchor_pin_policy_report or {}).get(
                            "signer_root_active", False
                        )
                    ),
                    "trust_root_state_anchor_pin_policy_signature_valid": (
                        root_state_anchor_pin_policy_report.get("signature_valid")
                        if root_state_anchor_pin_policy_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_signature_sha256": (
                        root_state_anchor_pin_policy_report.get("signature_sha256")
                        if root_state_anchor_pin_policy_report is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_sequence": (
                        anchor_pin_policy["pin_policy_sequence"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_previous_sha256": (
                        anchor_pin_policy["previous_pin_policy_sha256"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_sha256": (
                        anchor_pin_policy["pin_policy_sha256"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_require_active_root": (
                        anchor_pin_policy["require_active_root"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_anchor_min_sequence": (
                        anchor_pin_policy["anchor_min_sequence"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_anchor_expect_sha256": (
                        anchor_pin_policy["anchor_expect_sha256"]
                        if anchor_pin_policy is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_configured": (
                        anchor_pin_policy_state is not None
                    ),
                    "trust_root_state_anchor_pin_policy_state_file": (
                        str(anchor_pin_policy_state_path)
                        if anchor_pin_policy_state_path is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_sequence": (
                        anchor_pin_policy_state_doc["pin_policy_sequence"]
                        if anchor_pin_policy_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_sha256": (
                        anchor_pin_policy_state_doc["state_sha256"]
                        if anchor_pin_policy_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_updated": bool(
                        anchor_pin_policy_state_updated
                    ),
                    "trust_root_state_anchor_pin_policy_state_transition": (
                        anchor_pin_policy_state_transition
                    ),
                    "trust_root_state_anchor_pin_policy_report": (
                        root_state_anchor_pin_policy_report
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_configured": (
                        anchor_pin_policy_state_anchor is not None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_valid": bool(
                        (
                            root_state_anchor_pin_policy_state_anchor_report
                            or {}
                        ).get("valid", False)
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence": (
                        anchor_pin_policy_state_anchor["min_pin_policy_sequence"]
                        if anchor_pin_policy_state_anchor is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256": (
                        anchor_pin_policy_state_anchor["pin_policy_sha256"]
                        if anchor_pin_policy_state_anchor is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_sha256": (
                        anchor_pin_policy_state_anchor["anchor_sha256"]
                        if anchor_pin_policy_state_anchor is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_key_id": (
                        root_state_anchor_pin_policy_state_anchor_report.get(
                            "signer_key_id"
                        )
                        if root_state_anchor_pin_policy_state_anchor_report
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_root_status": (
                        root_state_anchor_pin_policy_state_anchor_report.get(
                            "signer_root_status"
                        )
                        if root_state_anchor_pin_policy_state_anchor_report
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_root_active": bool(
                        (
                            root_state_anchor_pin_policy_state_anchor_report
                            or {}
                        ).get("signer_root_active", False)
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_signature_valid": (
                        root_state_anchor_pin_policy_state_anchor_report.get(
                            "signature_valid"
                        )
                        if root_state_anchor_pin_policy_state_anchor_report
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_signature_sha256": (
                        root_state_anchor_pin_policy_state_anchor_report.get(
                            "signature_sha256"
                        )
                        if root_state_anchor_pin_policy_state_anchor_report
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_require_active_root": (
                        root_state_anchor_pin_policy_state_anchor_report.get(
                            "require_active_root"
                        )
                        if root_state_anchor_pin_policy_state_anchor_report
                        is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_report": (
                        root_state_anchor_pin_policy_state_anchor_report
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_chained": bool(
                        anchor_pin_policy_state_anchor is not None
                        and "anchor_sequence" in anchor_pin_policy_state_anchor
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_sequence": (
                        anchor_pin_policy_state_anchor.get("anchor_sequence")
                        if anchor_pin_policy_state_anchor is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_previous_sha256": (
                        anchor_pin_policy_state_anchor.get("previous_anchor_sha256")
                        if anchor_pin_policy_state_anchor is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_configured": bool(
                        anchor_pin_policy_state_anchor_state_doc is not None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_sequence": (
                        anchor_pin_policy_state_anchor_state_doc.get(
                            "anchor_sequence"
                        )
                        if anchor_pin_policy_state_anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_min_pin_policy_sequence": (
                        anchor_pin_policy_state_anchor_state_doc.get(
                            "min_pin_policy_sequence"
                        )
                        if anchor_pin_policy_state_anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_pin_policy_sha256": (
                        anchor_pin_policy_state_anchor_state_doc.get(
                            "pin_policy_sha256"
                        )
                        if anchor_pin_policy_state_anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_anchor_sha256": (
                        anchor_pin_policy_state_anchor_state_doc.get(
                            "anchor_sha256"
                        )
                        if anchor_pin_policy_state_anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_sha256": (
                        anchor_pin_policy_state_anchor_state_doc.get("state_sha256")
                        if anchor_pin_policy_state_anchor_state_doc is not None
                        else None
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_updated": bool(
                        anchor_pin_policy_state_anchor_state_updated
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_transition": (
                        anchor_pin_policy_state_anchor_state_transition
                    ),
                    "trust_root_state_anchor_pin_policy_state_anchor_state_file": (
                        str(anchor_pin_policy_state_anchor_state_path)
                        if anchor_pin_policy_state_anchor_state_path is not None
                        else None
                    ),
                }
        elif witness_set_policy_trust is not None:
            raise ValueError("witness_set_policy_trust requires witness_set_policy")
        elif (
            witness_set_policy_public_key is not None
            or witness_set_policy_public_key_id
            or witness_set_policy_state is not None
        ):
            raise ValueError(
                "witness_set_policy_public_key/key_id/state require witness_set_policy"
            )
        elif (
            witness_set_policy_trust_bundle is not None
            or witness_set_policy_trust_bundle_public_key is not None
            or witness_set_policy_trust_bundle_public_key_id
            or witness_set_policy_trust_bundle_state is not None
            or witness_set_policy_trust_bundle_trust is not None
            or witness_set_policy_trust_bundle_trust_root_state is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_signature
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_state
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
            is not None
            or witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
            is not None
        ):
            raise ValueError(
                "witness_set_policy_trust_bundle/key_id/state/trust require "
                "witness_set_policy_trust and witness_set_policy"
            )
        self._thread_lock = threading.Lock()
        # 启动即校验已有账本、签名检查点与外部见证锚点，异常时直接失败关闭。
        self._load_state(recover=True)

    def _witness_summary_from_report(
        self, report: dict[str, Any], *, spec: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        summary = {
            "configured": True,
            "valid": bool(report["valid"]),
            "url": spec["url"] if spec is not None else self.witness_url,
            "witness_id": report["witness_id"],
            "witness_key_id": report["witness_key_id"],
            "witness_seq": report["witness_seq"],
            "witnessed_at": report["witnessed_at"],
            "receiver_key_id": report["receiver_key_id"],
            "checkpoint_sha256": report["checkpoint_sha256"],
            "checkpoint_records": report["checkpoint_records"],
            "checkpoint_last_seq": report["checkpoint_last_seq"],
            "checkpoint_accepted": report["checkpoint_accepted"],
            "checkpoint_duplicates": report["checkpoint_duplicates"],
            "checkpoint_head_hash": report["checkpoint_head_hash"],
            "checkpoint_updated_at": report["checkpoint_updated_at"],
            "receipt_sha256": report["receipt_sha256"],
        }
        if spec is not None:
            summary["state"] = "synced"
        return summary

    def _validate_witness_receipt_document(
        self, doc: Any
    ) -> dict[str, Any]:
        report = verify_checkpoint_witness_receipt(
            doc,
            self.witness_public_key,
            self.witness_key_id,
            expected_witness_id=self.witness_id,
            expected_receiver_key_id=self.receipt_key_id,
        )
        if not report["valid"]:
            raise CheckpointWitnessError(
                "checkpoint witness receipt invalid: "
                + "; ".join(report["errors"][:5])
            )
        return report

    def _witness_fetch_receipt(self) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
        status, body = _witness_http_request(
            "GET",
            self.witness_url,
            token=self.witness_token,
            timeout=self.witness_timeout,
        )
        if status == 404:
            if isinstance(body, dict) and body.get("error") == "no checkpoint anchor yet":
                return None, None
            raise CheckpointWitnessError(
                f"checkpoint witness GET failed with HTTP 404: {body}"
            )
        if status != 200 or not isinstance(body, dict):
            detail = body.get("error") if isinstance(body, dict) else str(body)[:200]
            raise CheckpointWitnessError(
                f"checkpoint witness GET failed: HTTP {status}: {detail}"
            )
        report = self._validate_witness_receipt_document(body)
        return body, report

    def _witness_post_checkpoint(self, checkpoint_doc: dict[str, Any]) -> dict[str, Any]:
        status, body = _witness_http_request(
            "POST",
            self.witness_url,
            payload=checkpoint_doc,
            token=self.witness_token,
            timeout=self.witness_timeout,
        )
        if status not in (200, 201) or not isinstance(body, dict):
            detail = body.get("error") if isinstance(body, dict) else str(body)[:200]
            raise CheckpointWitnessError(
                f"checkpoint witness POST failed: HTTP {status}: {detail}"
            )
        report = self._validate_witness_receipt_document(body)
        anchored_ok = (
            report["checkpoint_sha256"] == checkpoint_doc["checkpoint_sha256"]
            and report["checkpoint_records"] == checkpoint_doc["records"]
            and report["checkpoint_last_seq"] == checkpoint_doc["last_seq"]
            and report["checkpoint_accepted"] == checkpoint_doc["accepted"]
            and report["checkpoint_duplicates"] == checkpoint_doc["duplicates"]
            and report["checkpoint_head_hash"] == checkpoint_doc["head_hash"]
        )
        if not anchored_ok:
            raise CheckpointWitnessError(
                "checkpoint witness receipt does not match submitted receiver checkpoint"
            )
        summary = self._witness_summary_from_report(report)
        summary["post_status"] = status
        return summary

    def _sync_witness(
        self, checkpoint_doc: dict[str, Any], *, recover: bool
    ) -> dict[str, Any]:
        """与独立见证锚点核对；配置后任何不可达或异常均失败关闭。"""
        if not self.witness_url:
            return {"configured": False, "valid": False}
        checkpoint_report = {
            "records": checkpoint_doc["records"],
            "last_seq": checkpoint_doc["last_seq"],
            "accepted": checkpoint_doc["accepted"],
            "duplicates": checkpoint_doc["duplicates"],
            "head_hash": checkpoint_doc["head_hash"],
        }
        receipt_doc, report = self._witness_fetch_receipt()
        if receipt_doc is None or report is None:
            if not recover:
                raise CheckpointWitnessError(
                    "checkpoint witness has no anchor for receiver ledger; recovery required"
                )
            if checkpoint_doc["records"] == 0 or self.witness_bootstrap:
                return self._witness_post_checkpoint(checkpoint_doc)
            raise CheckpointWitnessError(
                "checkpoint witness has no anchor for non-empty receiver ledger; "
                "use --witness-bootstrap only for explicit initial migration"
            )
        summary = self._witness_summary_from_report(report)
        comparison = compare_checkpoint_witness_to_local(report, checkpoint_report)
        if comparison["rolled_back"]:
            raise CheckpointWitnessError(
                "receiver ledger rolled back behind checkpoint witness: "
                f"local records {comparison['local_records']} < anchored records "
                f"{comparison['anchored_records']}"
            )
        if comparison["forked"]:
            detail = "; ".join(comparison["mismatches"][:5]) or (
                "checkpoint differs from witness anchor at same records"
            )
            raise CheckpointWitnessError(
                "receiver ledger forked at witness-anchored records "
                f"{comparison['anchored_records']}: {detail}"
            )
        if comparison["exact"]:
            if report["checkpoint_sha256"] == checkpoint_doc["checkpoint_sha256"]:
                return summary
            if not recover:
                raise CheckpointWitnessError(
                    "receiver checkpoint differs from witness-anchored checkpoint; "
                    "recovery required"
                )
            return self._witness_post_checkpoint(checkpoint_doc)
        # 本地账本严格领先见证锚点：仅在恢复/写后同步路径前向补锚。
        if not recover:
            raise CheckpointWitnessError(
                "receiver checkpoint ahead of checkpoint witness anchor; recovery required"
            )
        return self._witness_post_checkpoint(checkpoint_doc)

    def _write_witness_receipt_cache(
        self, synced: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]]
    ) -> None:
        if self.witness_receipt_dir is None:
            return
        self.witness_receipt_dir.mkdir(parents=True, exist_ok=True)
        order = {
            spec["witness_id"]: index
            for index, spec in enumerate(self.witness_specs)
        }
        wanted: set[str] = set()
        for spec, doc, _report in synced:
            index = order[spec["witness_id"]]
            safe_id = re.sub(r"[^A-Za-z0-9_.-]", "_", spec["witness_id"])
            target = (
                self.witness_receipt_dir
                / f"witness-receipt-{index + 1:02d}-{safe_id}.json"
            )
            wanted.add(target.name)
            temp = target.with_name(target.name + ".tmp")
            with temp.open("w", encoding="utf-8") as handle:
                handle.write(
                    json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temp, target)
        # 删除上一次同步遗留但本轮未同步的见证回执，避免离线核验误用陈旧回执。
        for existing in self.witness_receipt_dir.glob("witness-receipt-*.json"):
            if existing.name not in wanted:
                try:
                    existing.unlink()
                except OSError:
                    pass

    def _sync_witness_set(
        self, checkpoint_doc: dict[str, Any], *, recover: bool
    ) -> dict[str, Any]:
        """多见证法定人数同步：任一见证回滚/分叉即失败关闭，可用数不足法定人数失败关闭。"""
        if not self.witness_specs:
            return {"configured": False, "valid": False, "mode": "disabled"}
        checkpoint_report = {
            "records": checkpoint_doc["records"],
            "last_seq": checkpoint_doc["last_seq"],
            "accepted": checkpoint_doc["accepted"],
            "duplicates": checkpoint_doc["duplicates"],
            "head_hash": checkpoint_doc["head_hash"],
        }
        synced: list[tuple[dict[str, Any], dict[str, Any], dict[str, Any]]] = []
        pending: list[dict[str, Any]] = []
        errors: list[dict[str, str]] = []
        fatal: list[str] = []
        for spec in self.witness_specs:
            witness_id = spec["witness_id"]
            try:
                receipt_doc, report = fetch_checkpoint_witness_receipt_for_spec(
                    spec, self.receipt_key_id
                )
            except CheckpointWitnessError as exc:
                errors.append({"witness_id": witness_id, "error": str(exc)})
                continue
            if receipt_doc is None or report is None:
                if (
                    checkpoint_doc["records"] == 0
                    or self.witness_bootstrap
                    or bool(spec.get("bootstrap"))
                ):
                    if recover:
                        pending.append(spec)
                    else:
                        errors.append(
                            {
                                "witness_id": witness_id,
                                "error": (
                                    f"checkpoint witness {witness_id} has no anchor "
                                    "for current checkpoint; recovery required"
                                ),
                            }
                        )
                else:
                    errors.append(
                        {
                            "witness_id": witness_id,
                            "error": (
                                f"checkpoint witness {witness_id} has no anchor for "
                                "non-empty receiver ledger; use --witness-bootstrap "
                                "only for explicit initial migration"
                            ),
                        }
                    )
                continue
            comparison = compare_checkpoint_witness_to_local(report, checkpoint_report)
            if comparison["rolled_back"]:
                fatal.append(
                    f"witness {witness_id} reports receiver ledger rolled back behind "
                    f"checkpoint witness: local records {comparison['local_records']} "
                    f"< anchored records {comparison['anchored_records']}"
                )
                continue
            if comparison["forked"]:
                detail = "; ".join(comparison["mismatches"][:5]) or (
                    "checkpoint differs from witness anchor at same records"
                )
                fatal.append(
                    f"witness {witness_id} reports receiver ledger forked at "
                    f"witness-anchored records {comparison['anchored_records']}: {detail}"
                )
                continue
            if comparison["exact"]:
                if report["checkpoint_sha256"] == checkpoint_doc["checkpoint_sha256"]:
                    synced.append((spec, receipt_doc, report))
                elif recover:
                    pending.append(spec)
                else:
                    errors.append(
                        {
                            "witness_id": witness_id,
                            "error": (
                                f"checkpoint witness {witness_id} anchors a re-signed "
                                "checkpoint snapshot; recovery required"
                            ),
                        }
                    )
                continue
            # 本地账本严格领先该见证锚点：仅恢复/写后同步路径前向补锚。
            if recover:
                pending.append(spec)
            else:
                errors.append(
                    {
                        "witness_id": witness_id,
                        "error": (
                            f"receiver checkpoint ahead of checkpoint witness "
                            f"{witness_id} anchor; recovery required"
                        ),
                    }
                )
        if fatal:
            raise CheckpointWitnessError(
                "witness set consistency failure: " + "; ".join(fatal[:3])
            )
        for spec in pending:
            witness_id = spec["witness_id"]
            try:
                receipt_doc, report = post_checkpoint_witness_for_spec(
                    spec, checkpoint_doc, self.receipt_key_id
                )
            except CheckpointWitnessError as exc:
                errors.append({"witness_id": witness_id, "error": str(exc)})
                continue
            synced.append((spec, receipt_doc, report))
        order = {
            spec["witness_id"]: index
            for index, spec in enumerate(self.witness_specs)
        }
        synced.sort(key=lambda item: order[item[0]["witness_id"]])
        if len(synced) < self.witness_quorum:
            detail = "; ".join(
                f"{item['witness_id']}: {item['error']}" for item in errors[:5]
            ) or "no valid witness receipts"
            raise CheckpointWitnessError(
                "checkpoint witness quorum not met: "
                f"{len(synced)}/{self.witness_total} witnesses synchronized "
                f"(quorum {self.witness_quorum}): {detail}"
            )
        for spec, _receipt_doc, report in synced:
            if report["checkpoint_sha256"] != checkpoint_doc["checkpoint_sha256"]:
                raise CheckpointWitnessError(
                    "witness set receipts bind inconsistent checkpoint snapshots"
                )
        self._write_witness_receipt_cache(synced)
        summaries = [
            self._witness_summary_from_report(report, spec=spec)
            for spec, _receipt_doc, report in synced
        ]
        return {
            "configured": True,
            "valid": True,
            "mode": "quorum",
            "quorum": self.witness_quorum,
            "total": self.witness_total,
            "synced": len(synced),
            "witnesses": summaries,
            "errors": errors,
            "checkpoint_sha256": checkpoint_doc["checkpoint_sha256"],
            "checkpoint_records": checkpoint_doc["records"],
            "checkpoint_last_seq": checkpoint_doc["last_seq"],
            "checkpoint_accepted": checkpoint_doc["accepted"],
            "checkpoint_duplicates": checkpoint_doc["duplicates"],
            "checkpoint_head_hash": checkpoint_doc["head_hash"],
        }

    def _sync_configured_witness(
        self, checkpoint_doc: dict[str, Any], *, recover: bool
    ) -> dict[str, Any]:
        if self.witness_specs:
            return self._sync_witness_set(checkpoint_doc, recover=recover)
        return self._sync_witness(checkpoint_doc, recover=recover)

    def _load_state(self, *, recover: bool) -> dict[str, Any]:
        ledger_state = load_alert_receiver_ledger(self.ledger_path)
        checkpoint_state: dict[str, Any]
        if not self.checkpoint_path.exists():
            if ledger_state["records"] > 0:
                raise ValueError(
                    "monitor alert receiver checkpoint missing for non-empty ledger"
                )
            if not recover:
                raise ValueError("monitor alert receiver checkpoint does not exist")
            doc = build_alert_receiver_checkpoint(
                records=0,
                last_seq=0,
                accepted=0,
                duplicates=0,
                head_hash=ZERO_HASH,
                receipt_key=self.receipt_key,
                receipt_key_id=self.receipt_key_id,
                updated_at=anchor.utc_now(),
            )
            _write_checkpoint_file(self.checkpoint_path, doc)
            checkpoint_state = inspect_alert_receiver_checkpoint(
                self.checkpoint_path, self._receipt_public_key, self.receipt_key_id
            )
        else:
            checkpoint_state = inspect_alert_receiver_checkpoint(
                self.checkpoint_path, self._receipt_public_key, self.receipt_key_id
            )
            if not checkpoint_state["valid"]:
                raise ValueError(
                    "monitor alert receiver checkpoint invalid: "
                    + "; ".join(checkpoint_state["errors"][:5])
                )
            comparison = compare_checkpoint_to_ledger(checkpoint_state, ledger_state)
            if comparison["exact"]:
                pass
            elif comparison["ledger_ahead"] and comparison["prefix_matches"]:
                # 仅允许账本在已验证前缀之后追加（崩溃恢复）；截断/分叉一律失败关闭。
                if not recover:
                    raise ValueError(
                        "monitor alert receiver ledger ahead of signed checkpoint; "
                        "recovery required"
                    )
                doc = build_alert_receiver_checkpoint(
                    records=ledger_state["records"],
                    last_seq=ledger_state["last_seq"],
                    accepted=ledger_state["accepted"],
                    duplicates=ledger_state["duplicates"],
                    head_hash=ledger_state["head_hash"],
                    receipt_key=self.receipt_key,
                    receipt_key_id=self.receipt_key_id,
                    updated_at=anchor.utc_now(),
                )
                _write_checkpoint_file(self.checkpoint_path, doc)
                checkpoint_state = inspect_alert_receiver_checkpoint(
                    self.checkpoint_path, self._receipt_public_key, self.receipt_key_id
                )
            else:
                detail = "; ".join(comparison["mismatches"][:5]) or (
                    "checkpoint does not match ledger"
                )
                raise ValueError(
                    "monitor alert receiver checkpoint mismatch: " + detail
                )
        if not checkpoint_state["valid"]:
            raise ValueError(
                "monitor alert receiver checkpoint invalid: "
                + "; ".join(checkpoint_state["errors"][:5])
            )
        if (
            checkpoint_state["records"] != ledger_state["records"]
            or checkpoint_state["head_hash"] != ledger_state["head_hash"]
        ):
            raise ValueError(
                "monitor alert receiver checkpoint does not match ledger after validation"
            )
        ledger_state["checkpoint_records"] = checkpoint_state["records"]
        ledger_state["checkpoint_last_seq"] = checkpoint_state["last_seq"]
        ledger_state["checkpoint_head_hash"] = checkpoint_state["head_hash"]
        ledger_state["checkpoint_sha256"] = checkpoint_state["checkpoint_sha256"]
        ledger_state["witness"] = self._sync_configured_witness(
            checkpoint_state["document"], recover=recover
        )
        return ledger_state

    def _respond(self, status: int, payload: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return status, payload

    def _authorized(self, headers: dict[str, str]) -> bool:
        if not self.bearer_token:
            return True
        value = headers.get("authorization", "")
        return hmac.compare_digest(value, f"Bearer {self.bearer_token}")

    def health(self) -> tuple[int, dict[str, Any]]:
        try:
            with self._thread_lock:
                with monitor.state_lock(
                    self.ledger_path, timeout=self.lock_timeout
                ):
                    state = self._load_state(recover=False)
        except (OSError, ValueError, monitor.MonitorError) as exc:
            return self._respond(
                500,
                {"status": "error", "service_version": SERVICE_VERSION, "error": str(exc)},
            )
        witness = state["witness"]
        witness_mode = witness.get("mode") or (
            "single" if self.witness_url else "disabled"
        )
        witness_quorum = witness.get(
            "quorum", 1 if self.witness_url else 0
        )
        witness_total = witness.get("total", 1 if self.witness_url else 0)
        witness_synced = witness.get(
            "synced",
            (1 if witness.get("valid") else 0) if self.witness_url else 0,
        )
        return self._respond(
            200,
            {
                "status": "ok",
                "service_version": SERVICE_VERSION,
                "ledger_records": state["records"],
                "last_seq": state["last_seq"],
                "accepted": state["accepted"],
                "duplicates": state["duplicates"],
                "head_hash": state["head_hash"],
                "checkpoint_valid": True,
                "checkpoint_records": state["checkpoint_records"],
                "checkpoint_last_seq": state["checkpoint_last_seq"],
                "checkpoint_head_hash": state["checkpoint_head_hash"],
                "checkpoint_sha256": state["checkpoint_sha256"],
                "checkpoint_file": str(self.checkpoint_path),
                "sender_key_id": self.public_key_id,
                "receiver_key_id": self.receipt_key_id,
                "witness_configured": bool(witness["configured"]),
                "witness_valid": bool(witness["valid"]),
                "witness_mode": witness_mode,
                "witness_quorum": witness_quorum,
                "witness_total": witness_total,
                "witness_synced": witness_synced,
                "witness_url": witness.get("url"),
                "witness_id": witness.get("witness_id"),
                "witness_key_id": witness.get("witness_key_id"),
                "witness_seq": witness.get("witness_seq"),
                "witnessed_at": witness.get("witnessed_at"),
                "witness_checkpoint_records": witness.get("checkpoint_records"),
                "witness_checkpoint_head_hash": witness.get("checkpoint_head_hash"),
                "witness_checkpoint_sha256": witness.get("checkpoint_sha256"),
                "witness_receipt_sha256": witness.get("receipt_sha256"),
                "witness_receipts": witness.get("witnesses", []),
                "witness_errors": witness.get("errors", []),
                "witness_set_policy_configured": bool(
                    self.witness_set_policy_summary.get("configured")
                ),
                "witness_set_policy_valid": bool(
                    self.witness_set_policy_summary.get("valid")
                ),
                "witness_set_policy_id": self.witness_set_policy_summary.get("policy_id"),
                "witness_set_policy_sequence": self.witness_set_policy_summary.get("policy_sequence"),
                "witness_set_policy_sha256": self.witness_set_policy_summary.get("policy_sha256"),
                "witness_set_policy_config_sha256": self.witness_set_policy_summary.get("config_sha256"),
                "witness_set_policy_signer_key_id": self.witness_set_policy_summary.get("signer_key_id"),
                "witness_set_policy_trust_mode": self.witness_set_policy_summary.get("trust_mode"),
                "witness_set_policy_active_key_id": self.witness_set_policy_summary.get("active_key_id"),
                "witness_set_policy_trust_config_sha256": self.witness_set_policy_summary.get("trust_config_sha256"),
                "witness_set_policy_signer_status": self.witness_set_policy_summary.get("signer_status"),
                "witness_set_policy_state_file": self.witness_set_policy_summary.get("state_file"),
                "witness_set_policy_state_sequence": self.witness_set_policy_summary.get("state_sequence"),
                "witness_set_policy_state_updated": self.witness_set_policy_summary.get("state_updated"),
                "witness_set_policy": self.witness_set_policy_summary,
                "witness_set_policy_trust_bundle_configured": bool(
                    self.witness_set_policy_trust_bundle_summary.get("configured")
                ),
                "witness_set_policy_trust_bundle_valid": bool(
                    self.witness_set_policy_trust_bundle_summary.get("valid")
                ),
                "witness_set_policy_trust_bundle_id": self.witness_set_policy_trust_bundle_summary.get(
                    "bundle_id"
                ),
                "witness_set_policy_trust_bundle_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "bundle_sequence"
                ),
                "witness_set_policy_trust_bundle_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "bundle_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_config_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_config_sha256"
                ),
                "witness_set_policy_trust_bundle_signer_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "signer_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_mode": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_mode"
                ),
                "witness_set_policy_trust_bundle_signer_trust_config_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "signer_trust_config_sha256"
                ),
                "witness_set_policy_trust_bundle_active_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "active_key_id"
                ),
                "witness_set_policy_trust_bundle_signer_status": self.witness_set_policy_trust_bundle_summary.get(
                    "signer_status"
                ),
                "witness_set_policy_trust_bundle_state_file": self.witness_set_policy_trust_bundle_summary.get(
                    "state_file"
                ),
                "witness_set_policy_trust_bundle_state_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "state_sequence"
                ),
                "witness_set_policy_trust_bundle_state_updated": self.witness_set_policy_trust_bundle_summary.get(
                    "state_updated"
                ),
                "witness_set_policy_trust_bundle": self.witness_set_policy_trust_bundle_summary,
                "witness_set_policy_trust_bundle_trust_config_signed": bool(
                    self.witness_set_policy_trust_bundle_summary.get(
                        "trust_config_signature_configured"
                    )
                ),
                "witness_set_policy_trust_bundle_trust_config_signature_required": bool(
                    self.witness_set_policy_trust_bundle_summary.get(
                        "trust_config_signature_required"
                    )
                ),
                "witness_set_policy_trust_bundle_trust_config_signer_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_config_signer_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_config_signature_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_config_signature_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_key_count": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_key_count"
                ),
                "witness_set_policy_trust_bundle_trust_root_key_ids": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_key_ids"
                ),
                "witness_set_policy_trust_bundle_trust_root_trust_mode": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_trust_mode"
                ),
                "witness_set_policy_trust_bundle_trust_root_config_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_config_sha256"
                ),
                "witness_set_policy_trust_bundle_active_trust_root_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "active_trust_root_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_root_status": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_status"
                ),
                "witness_set_policy_trust_bundle_trust_root_signer_active": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_signer_active"
                ),
                "witness_set_policy_trust_bundle_require_active_trust_root": self.witness_set_policy_trust_bundle_summary.get(
                    "require_active_trust_root"
                ),
                "witness_set_policy_trust_bundle_trust_root_active_key_count": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_active_key_count"
                ),
                "witness_set_policy_trust_bundle_trust_root_previous_key_count": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_previous_key_count"
                ),
                "witness_set_policy_trust_bundle_trust_root_revoked_key_count": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_revoked_key_count"
                ),
                "witness_set_policy_trust_bundle_trust_root_config_chained": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_config_chained"
                ),
                "witness_set_policy_trust_bundle_trust_root_config_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_config_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_config_previous_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_config_previous_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_updated": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_updated"
                ),
                "witness_set_policy_trust_bundle_trust_root_config_transition": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_config_transition"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_min_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_root_config_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_root_config_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_signer_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_signer_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_signer_root_status": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_signer_root_status"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_signature_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_signature_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_chained": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_chained"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_previous_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_previous_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_state_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_state_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_min_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_state_min_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_updated": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_state_updated"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state_transition": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_state_transition"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence_pin": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_min_sequence_pin"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256_pin": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_expect_sha256_pin"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signer_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_signer_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signer_root_status": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_signer_root_status"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_require_active_root": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_require_active_root"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_anchor_min_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_anchor_min_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_anchor_expect_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_anchor_expect_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_transition": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_transition"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_min_pin_policy_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_pin_policy_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_key_id": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_key_id"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_root_status": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_root_status"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signer_root_active": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_signer_root_active"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_valid": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_signature_valid"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_require_active_root": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_require_active_root"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_chained": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_chained"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_previous_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_previous_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_configured": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_configured"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_min_pin_policy_sequence": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_min_pin_policy_sequence"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_sha256": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_sha256"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_updated": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_updated"
                ),
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_transition": self.witness_set_policy_trust_bundle_summary.get(
                    "trust_root_state_anchor_pin_policy_state_anchor_state_transition"
                ),
            },
        )

    def handle_alert(
        self, headers: dict[str, str], body: bytes
    ) -> tuple[int, dict[str, Any]]:
        h = {str(k).lower(): str(v) for k, v in headers.items()}
        if not self._authorized(h):
            return self._respond(
                401,
                {"accepted": False, "error": "missing or invalid bearer token"},
            )
        content_type = h.get("content-type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            return self._respond(
                415,
                {"accepted": False, "error": "Content-Type must be application/json"},
            )
        if len(body) > self.max_body_bytes:
            return self._respond(
                413,
                {
                    "accepted": False,
                    "error": f"request body exceeds {self.max_body_bytes} bytes",
                },
            )
        try:
            envelope = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return self._respond(
                400,
                {"accepted": False, "error": f"invalid JSON body: {exc}"},
            )
        try:
            monitor.validate_monitor_alert_envelope(envelope)
        except ValueError as exc:
            return self._respond(
                400,
                {"accepted": False, "error": f"invalid alert envelope: {exc}"},
            )
        header_key_id = h.get("x-framepilot-alert-key-id", "")
        header_alert_sha = h.get("x-framepilot-alert-sha256", "")
        if not header_key_id:
            return self._respond(
                400,
                {"accepted": False, "error": "missing X-FramePilot-Alert-Key-Id header"},
            )
        if not header_alert_sha:
            return self._respond(
                400,
                {"accepted": False, "error": "missing X-FramePilot-Alert-SHA256 header"},
            )
        verify = monitor.verify_monitor_alert_envelope(
            envelope, self.public_key, self.public_key_id
        )
        if not verify["valid"]:
            return self._respond(
                422,
                {
                    "accepted": False,
                    "error": "alert envelope verification failed",
                    "errors": verify["errors"],
                },
            )
        if header_key_id != envelope["sender_key_id"]:
            return self._respond(
                422,
                {
                    "accepted": False,
                    "error": "X-FramePilot-Alert-Key-Id does not match envelope sender_key_id",
                },
            )
        if not hmac.compare_digest(header_alert_sha, envelope["alert_sha256"]):
            return self._respond(
                422,
                {
                    "accepted": False,
                    "error": "X-FramePilot-Alert-SHA256 does not match envelope alert_sha256",
                },
            )
        with self._thread_lock:
            try:
                with monitor.state_lock(
                    self.ledger_path, timeout=self.lock_timeout
                ):
                    state = self._load_state(recover=True)
                    disposition = (
                        "duplicate"
                        if envelope["alert_sha256"] in state["accepted_alert_shas"]
                        else "accepted"
                    )
                    received_at = anchor.utc_now()
                    receipt = build_alert_receipt(
                        envelope,
                        self.receipt_key,
                        self.receipt_key_id,
                        disposition=disposition,
                        received_at=received_at,
                    )
                    record = build_ledger_record(
                        ledger_seq=state["records"] + 1,
                        recorded_at=received_at,
                        disposition=disposition,
                        envelope=envelope,
                        receipt=receipt,
                        prev_hash=state["head_hash"],
                    )
                    self.ledger_path.parent.mkdir(parents=True, exist_ok=True)
                    with self.ledger_path.open("a", encoding="utf-8") as handle:
                        handle.write(
                            json.dumps(record, ensure_ascii=False) + "\n"
                        )
                        handle.flush()
                        os.fsync(handle.fileno())
                    if self.receipt_dir is not None:
                        _write_receipt_file(
                            self.receipt_dir, receipt, record["ledger_seq"]
                        )
                    checkpoint = build_alert_receiver_checkpoint(
                        records=record["ledger_seq"],
                        last_seq=record["ledger_seq"],
                        accepted=state["accepted"]
                        + (1 if disposition == "accepted" else 0),
                        duplicates=state["duplicates"]
                        + (1 if disposition == "duplicate" else 0),
                        head_hash=record["record_hash"],
                        receipt_key=self.receipt_key,
                        receipt_key_id=self.receipt_key_id,
                        updated_at=received_at,
                    )
                    _write_checkpoint_file(self.checkpoint_path, checkpoint)
                    witness_summary = self._sync_configured_witness(
                        checkpoint, recover=True
                    )
            except (OSError, ValueError, monitor.MonitorError) as exc:
                return self._respond(
                    500,
                    {
                        "accepted": False,
                        "error": f"failed to persist alert receipt: {exc}",
                    },
                )
        status = 201 if disposition == "accepted" else 200
        return self._respond(
            status,
            {
                "accepted": True,
                "duplicate": disposition == "duplicate",
                "disposition": disposition,
                "alert_sha256": envelope["alert_sha256"],
                "envelope_sha256": receipt["envelope_sha256"],
                "ledger_seq": record["ledger_seq"],
                "ledger_record_hash": record["record_hash"],
                "checkpoint_head_hash": checkpoint["head_hash"],
                "checkpoint_sha256": checkpoint["checkpoint_sha256"],
                "witness_configured": bool(witness_summary["configured"]),
                "witness_valid": bool(witness_summary["valid"]),
                "witness_mode": witness_summary.get("mode")
                or ("single" if self.witness_url else "disabled"),
                "witness_quorum": witness_summary.get(
                    "quorum", 1 if self.witness_url else 0
                ),
                "witness_total": witness_summary.get(
                    "total", 1 if self.witness_url else 0
                ),
                "witness_synced": witness_summary.get(
                    "synced",
                    (1 if witness_summary.get("valid") else 0)
                    if self.witness_url
                    else 0,
                ),
                "witness_id": witness_summary.get("witness_id"),
                "witness_key_id": witness_summary.get("witness_key_id"),
                "witness_seq": witness_summary.get("witness_seq"),
                "witness_receipt_sha256": witness_summary.get("receipt_sha256"),
                "witness_checkpoint_sha256": witness_summary.get("checkpoint_sha256"),
                "witness_receipts": witness_summary.get("witnesses", []),
                "receipt": receipt,
                "receipt_sha256": receipt["receipt_sha256"],
                "receiver_key_id": receipt["receiver_key_id"],
                "received_at": receipt["received_at"],
            },
        )

    def process_request(
        self, method: str, path: str, headers: dict[str, str], body: bytes
    ) -> tuple[int, dict[str, Any]]:
        clean_path = path.split("?", 1)[0]
        if clean_path == HEALTH_PATH:
            if method != "GET":
                return self._respond(
                    405, {"accepted": False, "error": "method not allowed"}
                )
            return self.health()
        if clean_path != ALERT_PATH:
            return self._respond(404, {"accepted": False, "error": "not found"})
        if method != "POST":
            return self._respond(
                405, {"accepted": False, "error": "method not allowed"}
            )
        return self.handle_alert(headers, body)


def make_http_server(
    host: str, port: int, app: AlertReceiverApp
) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        server_version = "FramePilotAlertReceiver/" + SERVICE_VERSION
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:  # noqa: A003
            sys.stderr.write(
                "%s - - [%s] %s\n"
                % (self.client_address[0], self.log_date_time_string(), fmt % args)
            )
        def _dispatch(self, method: str) -> None:
            try:
                length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                length = -1
                body = b""
            if length < 0:
                payload = json.dumps(
                    {"accepted": False, "error": "invalid Content-Length"}
                ).encode("utf-8")
                self.send_response(400)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            # 超过上限时只读取有限字节，避免无界内存消耗。
            read_limit = app.max_body_bytes + 1
            body = self.rfile.read(min(length, read_limit)) if length else b""
            if length > app.max_body_bytes and len(body) > app.max_body_bytes:
                body = b"x" * (app.max_body_bytes + 1)
            headers = {k.lower(): v for k, v in self.headers.items()}
            status, result = app.process_request(method, self.path, headers, body)
            payload = json.dumps(result, ensure_ascii=False).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch("PUT")

    return ThreadingHTTPServer((host, port), Handler)


def _parse_listen(value: str) -> tuple[str, int]:
    if not isinstance(value, str) or ":" not in value:
        raise ValueError("--listen must be HOST:PORT")
    host, port_text = value.rsplit(":", 1)
    if not host:
        raise ValueError("--listen host is required")
    try:
        port = int(port_text)
    except ValueError as exc:
        raise ValueError("--listen port must be an integer") from exc
    if not (1 <= port <= 65535):
        raise ValueError("--listen port must be between 1 and 65535")
    return host, port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "FramePilot 透明日志监控告警接收服务"
            "（幂等去重、签名回执、签名检查点与外部见证锚点）"
        )
    )
    parser.add_argument("--listen", default=DEFAULT_LISTEN, help="监听 HOST:PORT")
    parser.add_argument(
        "--public-key",
        default="",
        help="钉扎的告警签名 Ed25519 公钥 PEM 路径（--init-checkpoint 时可省略）",
    )
    parser.add_argument(
        "--receipt-key", required=True, help="接收回执与检查点签名 Ed25519 私钥 PEM 路径"
    )
    parser.add_argument("--ledger", required=True, help="只追加接收账本 JSONL 路径")
    parser.add_argument(
        "--checkpoint",
        default="",
        help="可选：签名检查点 JSON 路径；默认 <ledger>.checkpoint.json",
    )
    parser.add_argument(
        "--init-checkpoint",
        action="store_true",
        help="仅校验已有账本并补签检查点后退出，不启动服务",
    )
    parser.add_argument(
        "--receipt-dir",
        default="",
        help="可选：保存每份签名回执 JSON 的目录",
    )
    parser.add_argument(
        "--bearer-token",
        default="",
        help="可选：请求 Bearer token；默认读取 FRAMEPILOT_ALERT_RECEIVER_TOKEN",
    )
    parser.add_argument(
        "--max-body-bytes",
        type=int,
        default=DEFAULT_MAX_BODY_BYTES,
        help="请求体最大字节数",
    )
    parser.add_argument(
        "--lock-timeout",
        type=float,
        default=monitor.DEFAULT_LOCK_TIMEOUT,
        help="账本文件锁超时秒数",
    )
    parser.add_argument(
        "--witness-url",
        default="",
        help="可选：独立检查点见证服务基址，如 http://127.0.0.1:18448",
    )
    parser.add_argument(
        "--witness-public-key",
        default="",
        help="启用 --witness-url 时必填：钉扎的见证方 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--witness-id",
        default="",
        help="启用 --witness-url 时必填：期望的见证服务 witness_id",
    )
    parser.add_argument(
        "--witness-token",
        default="",
        help="可选：访问见证服务的 Bearer token；默认读取 FRAMEPILOT_CHECKPOINT_WITNESS_TOKEN",
    )
    parser.add_argument(
        "--witness-timeout",
        type=float,
        default=5.0,
        help="访问检查点见证服务的 HTTP 超时秒数",
    )
    parser.add_argument(
        "--witness-bootstrap",
        action="store_true",
        help="仅首次迁移时显式允许把既有非空账本检查点登记为初始见证锚点",
    )
    parser.add_argument(
        "--witness-set-config",
        default="",
        help="可选：多见证法定人数 JSON 配置（与 --witness-url/--witness-public-key/--witness-id 互斥）",
    )
    parser.add_argument(
        "--witness-receipt-dir",
        default="",
        help="可选：保存各见证最新签名回执的目录（仅与 --witness-set-config 配合）",
    )
    parser.add_argument(
        "--witness-set-policy",
        default="",
        help="可选：多见证集合的 Ed25519 签名策略 JSON（需与 --witness-set-policy-public-key 同时提供）",
    )
    parser.add_argument(
        "--witness-set-policy-public-key",
        default="",
        help="启用 --witness-set-policy 时必填：钉扎的多见证策略 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--witness-set-policy-trust-config",
        default="",
        help="可选：多见证策略签名密钥信任集 JSON（含 active/previous_public_only/revoked）；与 --witness-set-policy-public-key 互斥",
    )
    parser.add_argument(
        "--witness-set-policy-state",
        default="",
        help="可选：策略序列防回滚状态文件；默认 <ledger>.witness-set-policy-state.json",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle",
        default="",
        help="可选：策略签名密钥信任集离线签名信封 JSON（需配合 --witness-set-policy-trust-config 与 --witness-set-policy-trust-bundle-public-key）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-public-key",
        default="",
        help="使用 --witness-set-policy-trust-bundle 时必填（除非提供信任根）：钉扎的信任集信封 Ed25519 公钥 PEM 路径",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-config",
        default="",
        help="可选：信任集信封签名密钥信任根 JSON（active/previous_public_only/revoked）；与 --witness-set-policy-trust-bundle-public-key 互斥",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-config-signature",
        default="",
        help="可选：信任根文件 Ed25519 离线签名 JSON（需配合 --witness-set-policy-trust-bundle-trust-config 与 --witness-set-policy-trust-bundle-trust-root-public-key）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-public-key",
        action="append",
        default=[],
        metavar="PATH",
        help="可重复：钉扎的信任根 Ed25519 公钥 PEM 路径（支持多根公钥轮换；需配合 --witness-set-policy-trust-bundle-trust-config-signature）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-config",
        default="",
        help="可选：信任根签名钉扎根公钥策略配置 JSON（active/previous_public_only/revoked）；与 --witness-set-policy-trust-bundle-trust-root-public-key 互斥，需配合 --witness-set-policy-trust-bundle-trust-config-signature",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state",
        default="",
        help="可选：根公钥策略配置序列防回滚状态文件（需配合 --witness-set-policy-trust-bundle-trust-root-config，配置须带 root_config_sequence 与 previous_root_config_sha256）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor",
        default="",
        help="可选：根公钥策略配置防回滚外部最低序号锚 JSON（需配合 --witness-set-policy-trust-bundle-trust-root-state 与 --witness-set-policy-trust-bundle-trust-root-config）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-signature",
        default="",
        help="可选：根公钥策略配置防回滚外部锚离线签名 JSON（需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-state",
        default="",
        help="可选：外部锚序列链持久化防回滚状态文件（需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor 与 --witness-set-policy-trust-bundle-trust-root-state-anchor-signature）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence",
        default="",
        help="可选：部署级外部锚最低链序号钉扎（正整数；需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256",
        default="",
        help="可选：部署级外部锚摘要精确钉扎（64 位小写十六进制；需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy",
        default="",
        help="可选：部署级锚钉扎策略 JSON（根钥签名，固化为 require_active_root、最低锚序号与锚摘要；需配合策略签名、策略状态与锚状态）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature",
        default="",
        help="可选：部署级锚钉扎策略离线签名 JSON（需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state",
        default="",
        help="可选：部署级锚钉扎策略序列持久化防回滚状态文件（需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor",
        default="",
        help="可选：锚钉扎策略状态外部签名锚 JSON（根钥签名，固化最低策略序号与策略摘要地板；需配合策略、策略状态与锚签名）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature",
        default="",
        help="可选：锚钉扎策略状态外部锚离线签名 JSON（需配合 --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state",
        default="",
        help="可选：策略状态外部锚持久化防回滚状态文件（按锚序列链拒绝整体回放到旧合法锚；需配合策略状态锚）",
    )
    parser.add_argument(
        "--require-signed-witness-set-policy-trust-bundle-trust-config",
        action="store_true",
        help="可选：要求信任根文件必须提供经钉扎根公钥验证的离线签名（需配合 --witness-set-policy-trust-bundle-trust-config）",
    )
    parser.add_argument(
        "--require-active-witness-set-policy-trust-bundle-trust-root",
        action="store_true",
        help="可选：要求信任根文件签名者必须是根公钥策略配置中的 active 根钥，拒绝 previous_public_only 与 revoked（需配合根公钥或策略配置）",
    )
    parser.add_argument(
        "--witness-set-policy-trust-bundle-state",
        default="",
        help="可选：信任集信封序列防回滚状态文件；默认 <ledger>.witness-set-policy-trust-bundle-state.json",
    )
    args = parser.parse_args(argv)
    try:
        ledger_path = Path(args.ledger.strip()).expanduser()
        checkpoint_path = (
            Path(args.checkpoint.strip()).expanduser()
            if args.checkpoint.strip()
            else default_checkpoint_path(ledger_path)
        )
        if not args.ledger.strip():
            raise ValueError("--ledger is required")
        if checkpoint_path.resolve() == ledger_path.resolve():
            raise ValueError("checkpoint path must differ from ledger path")
        receipt_key, receipt_key_id = monitor._load_ed25519_signing_key(
            args.receipt_key.strip(), "alert receipt"
        )
        if args.init_checkpoint:
            summary = initialize_alert_receiver_checkpoint(
                ledger_path=ledger_path,
                checkpoint_path=checkpoint_path,
                receipt_key=receipt_key,
                receipt_key_id=receipt_key_id,
            )
            print(json.dumps(summary, ensure_ascii=False), flush=True)
            return 0
        if not args.public_key.strip():
            raise ValueError("--public-key is required unless --init-checkpoint is used")
        host, port = _parse_listen(args.listen.strip())
        public_key, public_key_id = anchor.load_log_public_key(args.public_key.strip())
        bearer_token = (
            args.bearer_token.strip()
            or os.environ.get("FRAMEPILOT_ALERT_RECEIVER_TOKEN", "").strip()
        )
        witness_url = args.witness_url.strip()
        witness_id = args.witness_id.strip()
        witness_set_config_path = args.witness_set_config.strip()
        witness_receipt_dir = args.witness_receipt_dir.strip() or None
        witness_public_key = None
        witness_key_id = ""
        witness_set = None
        witness_set_policy = None
        witness_set_policy_public_key = None
        witness_set_policy_public_key_id = ""
        witness_set_policy_trust = None
        witness_set_policy_state = None
        witness_set_policy_trust_bundle = None
        witness_set_policy_trust_bundle_public_key = None
        witness_set_policy_trust_bundle_public_key_id = ""
        witness_set_policy_trust_bundle_state = None
        witness_set_policy_trust_bundle_trust = None
        witness_set_policy_trust_bundle_trust_signature = None
        witness_set_policy_trust_bundle_trust_root_keys = None
        witness_set_policy_trust_bundle_trust_root_config = None
        witness_set_policy_trust_bundle_trust_root_state = None
        witness_set_policy_trust_bundle_trust_root_state_anchor = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_signature = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_state = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature = None
        witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state = None
        anchor_min_sequence_pin: int | None = None
        anchor_expect_sha256_pin: str | None = None
        require_witness_set_policy_trust_bundle_trust_signature = bool(
            args.require_signed_witness_set_policy_trust_bundle_trust_config
        )
        require_active_witness_set_policy_trust_bundle_trust_root = bool(
            args.require_active_witness_set_policy_trust_bundle_trust_root
        )
        witness_token = (
            args.witness_token.strip()
            or os.environ.get("FRAMEPILOT_CHECKPOINT_WITNESS_TOKEN", "").strip()
        )
        if witness_set_config_path:
            if witness_url or args.witness_public_key.strip() or witness_id:
                raise ValueError(
                    "--witness-set-config cannot be combined with "
                    "--witness-url/--witness-public-key/--witness-id"
                )
            witness_set = load_checkpoint_witness_set_config(
                witness_set_config_path,
                default_token=witness_token,
                require_tokens=True,
            )
            policy_path = args.witness_set_policy.strip()
            policy_public_key_path = args.witness_set_policy_public_key.strip()
            policy_trust_path = args.witness_set_policy_trust_config.strip()
            policy_state_text = args.witness_set_policy_state.strip()
            policy_trust_bundle_path = (
                args.witness_set_policy_trust_bundle.strip()
            )
            policy_trust_bundle_public_key_path = (
                args.witness_set_policy_trust_bundle_public_key.strip()
            )
            policy_trust_bundle_trust_path = (
                args.witness_set_policy_trust_bundle_trust_config.strip()
            )
            policy_trust_bundle_state_text = (
                args.witness_set_policy_trust_bundle_state.strip()
            )
            policy_trust_bundle_trust_signature_path = (
                args.witness_set_policy_trust_bundle_trust_config_signature.strip()
            )
            policy_trust_bundle_trust_root_public_key_paths = [
                item.strip()
                for item in args.witness_set_policy_trust_bundle_trust_root_public_key
            ]
            policy_trust_bundle_trust_root_config_path = (
                args.witness_set_policy_trust_bundle_trust_root_config.strip()
            )
            policy_trust_bundle_trust_root_state_path = (
                args.witness_set_policy_trust_bundle_trust_root_state.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_signature_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_signature.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_state_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_state.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_min_sequence_text = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence.strip()
            )
            policy_trust_bundle_trust_root_state_anchor_expect_sha256_text = (
                args.witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256.strip()
            )
            if any(not item for item in policy_trust_bundle_trust_root_public_key_paths):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-public-key "
                    "must not be empty"
                )
            if (
                policy_trust_bundle_trust_root_config_path
                and policy_trust_bundle_trust_root_public_key_paths
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-config cannot "
                    "be combined with "
                    "--witness-set-policy-trust-bundle-trust-root-public-key"
                )
            trust_signature_options_present = bool(
                policy_trust_bundle_trust_signature_path
                or policy_trust_bundle_trust_root_public_key_paths
                or policy_trust_bundle_trust_root_config_path
                or policy_trust_bundle_trust_root_state_path
                or policy_trust_bundle_trust_root_state_anchor_path
                or policy_trust_bundle_trust_root_state_anchor_signature_path
                or policy_trust_bundle_trust_root_state_anchor_state_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
                or policy_trust_bundle_trust_root_state_anchor_min_sequence_text
                or policy_trust_bundle_trust_root_state_anchor_expect_sha256_text
                or require_witness_set_policy_trust_bundle_trust_signature
                or require_active_witness_set_policy_trust_bundle_trust_root
            )
            if (
                policy_trust_bundle_trust_root_state_path
                and not policy_trust_bundle_trust_root_config_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state requires "
                    "--witness-set-policy-trust-bundle-trust-root-config"
                )
            if policy_trust_bundle_trust_root_state_anchor_path and (
                not policy_trust_bundle_trust_root_state_path
                or not policy_trust_bundle_trust_root_config_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor "
                    "requires --witness-set-policy-trust-bundle-trust-root-state "
                    "and --witness-set-policy-trust-bundle-trust-root-config"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_signature_path
                and not policy_trust_bundle_trust_root_state_anchor_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-signature "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_path
                and not policy_trust_bundle_trust_root_state_anchor_signature_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-signature"
                )
            if policy_trust_bundle_trust_root_state_anchor_state_path and not (
                policy_trust_bundle_trust_root_state_anchor_path
                and policy_trust_bundle_trust_root_state_anchor_signature_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-state "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor "
                    "and --witness-set-policy-trust-bundle-trust-root-state-anchor-signature"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path
                and not policy_trust_bundle_trust_root_state_anchor_pin_policy_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path
                and not policy_trust_bundle_trust_root_state_anchor_pin_policy_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy"
                )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_path:
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature"
                    )
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state"
                    )
                if not policy_trust_bundle_trust_root_state_anchor_state_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-state"
                    )
            if (
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
                and not policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor"
                )
            if (
                policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
                and not policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature "
                    "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor"
                )
            if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path:
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy"
                    )
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature"
                    )
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state"
                    )
                if not policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature"
                    )
            anchor_min_sequence_pin: int | None = None
            if policy_trust_bundle_trust_root_state_anchor_min_sequence_text:
                if not policy_trust_bundle_trust_root_state_anchor_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor"
                    )
                try:
                    anchor_min_sequence_pin = int(
                        policy_trust_bundle_trust_root_state_anchor_min_sequence_text
                    )
                except ValueError as exc:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence "
                        "must be a positive integer"
                    ) from exc
                if anchor_min_sequence_pin < 1:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence "
                        "must be a positive integer"
                    )
            anchor_expect_sha256_pin: str | None = None
            if policy_trust_bundle_trust_root_state_anchor_expect_sha256_text:
                if not policy_trust_bundle_trust_root_state_anchor_path:
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256 "
                        "requires --witness-set-policy-trust-bundle-trust-root-state-anchor"
                    )
                if not anchor._is_hex64(
                    policy_trust_bundle_trust_root_state_anchor_expect_sha256_text
                ):
                    raise ValueError(
                        "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256 "
                        "must be 64 lowercase hex characters"
                    )
                anchor_expect_sha256_pin = (
                    policy_trust_bundle_trust_root_state_anchor_expect_sha256_text
                )
            if (
                policy_trust_bundle_trust_signature_path
                and not policy_trust_bundle_trust_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-config-signature "
                    "requires --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                policy_trust_bundle_trust_root_public_key_paths
                and not policy_trust_bundle_trust_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-public-key "
                    "requires --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                policy_trust_bundle_trust_root_config_path
                and not policy_trust_bundle_trust_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-config "
                    "requires --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                require_witness_set_policy_trust_bundle_trust_signature
                and not policy_trust_bundle_trust_path
            ):
                raise ValueError(
                    "--require-signed-witness-set-policy-trust-bundle-trust-config "
                    "requires --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                require_active_witness_set_policy_trust_bundle_trust_root
                and not policy_trust_bundle_trust_path
            ):
                raise ValueError(
                    "--require-active-witness-set-policy-trust-bundle-trust-root "
                    "requires --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                policy_trust_bundle_trust_signature_path
                and not (
                    policy_trust_bundle_trust_root_public_key_paths
                    or policy_trust_bundle_trust_root_config_path
                )
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-config-signature "
                    "requires --witness-set-policy-trust-bundle-trust-root-public-key "
                    "or --witness-set-policy-trust-bundle-trust-root-config"
                )
            if (
                policy_trust_bundle_trust_root_public_key_paths
                and not policy_trust_bundle_trust_signature_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-public-key "
                    "requires --witness-set-policy-trust-bundle-trust-config-signature"
                )
            if (
                policy_trust_bundle_trust_root_config_path
                and not policy_trust_bundle_trust_signature_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-root-config "
                    "requires --witness-set-policy-trust-bundle-trust-config-signature"
                )
            if (
                require_active_witness_set_policy_trust_bundle_trust_root
                and not (
                    policy_trust_bundle_trust_root_public_key_paths
                    or policy_trust_bundle_trust_root_config_path
                )
            ):
                raise ValueError(
                    "--require-active-witness-set-policy-trust-bundle-trust-root "
                    "requires --witness-set-policy-trust-bundle-trust-root-public-key "
                    "or --witness-set-policy-trust-bundle-trust-root-config"
                )
            if (
                require_witness_set_policy_trust_bundle_trust_signature
                and not policy_trust_bundle_trust_signature_path
            ):
                raise ValueError(
                    "--require-signed-witness-set-policy-trust-bundle-trust-config "
                    "requires --witness-set-policy-trust-bundle-trust-config-signature"
                )
            if trust_signature_options_present and not policy_trust_bundle_trust_path:
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-config-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-public-key/"
                    "--witness-set-policy-trust-bundle-trust-root-config/"
                    "--witness-set-policy-trust-bundle-trust-root-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256/"
                    "--require-signed-witness-set-policy-trust-bundle-trust-config/"
                    "--require-active-witness-set-policy-trust-bundle-trust-root "
                    "require --witness-set-policy-trust-bundle-trust-config"
                )
            if (
                policy_trust_bundle_public_key_path
                and not policy_trust_bundle_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-public-key requires "
                    "--witness-set-policy-trust-bundle"
                )
            if (
                policy_trust_bundle_trust_path
                and not policy_trust_bundle_path
            ):
                raise ValueError(
                    "--witness-set-policy-trust-bundle-trust-config requires "
                    "--witness-set-policy-trust-bundle"
                )
            if policy_trust_bundle_state_text and not policy_trust_bundle_path:
                raise ValueError(
                    "--witness-set-policy-trust-bundle-state requires "
                    "--witness-set-policy-trust-bundle"
                )
            if (
                policy_path
                or policy_public_key_path
                or policy_trust_path
                or policy_state_text
                or policy_trust_bundle_path
                or policy_trust_bundle_public_key_path
                or policy_trust_bundle_trust_path
                or policy_trust_bundle_state_text
                or policy_trust_bundle_trust_signature_path
                or policy_trust_bundle_trust_root_public_key_paths
                or policy_trust_bundle_trust_root_config_path
                or policy_trust_bundle_trust_root_state_path
                or policy_trust_bundle_trust_root_state_anchor_path
                or policy_trust_bundle_trust_root_state_anchor_signature_path
                or policy_trust_bundle_trust_root_state_anchor_state_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
                or policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
                or policy_trust_bundle_trust_root_state_anchor_min_sequence_text
                or policy_trust_bundle_trust_root_state_anchor_expect_sha256_text
                or require_witness_set_policy_trust_bundle_trust_signature
                or require_active_witness_set_policy_trust_bundle_trust_root
            ):
                if policy_trust_bundle_path:
                    if not policy_trust_path:
                        raise ValueError(
                            "--witness-set-policy-trust-bundle requires "
                            "--witness-set-policy-trust-config"
                        )
                    if (
                        policy_trust_bundle_public_key_path
                        and policy_trust_bundle_trust_path
                    ):
                        raise ValueError(
                            "--witness-set-policy-trust-bundle-trust-config cannot "
                            "be combined with "
                            "--witness-set-policy-trust-bundle-public-key"
                        )
                    if not (
                        policy_trust_bundle_public_key_path
                        or policy_trust_bundle_trust_path
                    ):
                        raise ValueError(
                            "--witness-set-policy-trust-bundle requires "
                            "--witness-set-policy-trust-bundle-public-key or "
                            "--witness-set-policy-trust-bundle-trust-config"
                        )
                if policy_trust_path and policy_public_key_path:
                    raise ValueError(
                        "--witness-set-policy-trust-config cannot be combined with "
                        "--witness-set-policy-public-key"
                    )
                if policy_trust_path:
                    if not policy_path:
                        raise ValueError(
                            "--witness-set-policy-trust-config requires --witness-set-policy"
                        )
                    witness_set_policy = load_witness_set_policy_file(policy_path)
                    witness_set_policy_trust = load_witness_set_policy_trust_config(
                        policy_trust_path
                    )
                    if policy_trust_bundle_path:
                        witness_set_policy_trust_bundle = (
                            load_witness_set_policy_trust_bundle_file(
                                policy_trust_bundle_path
                            )
                        )
                        if policy_trust_bundle_public_key_path:
                            (
                                witness_set_policy_trust_bundle_public_key,
                                witness_set_policy_trust_bundle_public_key_id,
                            ) = anchor.load_log_public_key(
                                policy_trust_bundle_public_key_path
                            )
                        else:
                            witness_set_policy_trust_bundle_trust = (
                                load_witness_set_policy_trust_bundle_trust_config(
                                    policy_trust_bundle_trust_path
                                )
                            )
                            if policy_trust_bundle_trust_signature_path:
                                witness_set_policy_trust_bundle_trust_signature = (
                                    load_witness_set_policy_trust_bundle_trust_config_signature(
                                        policy_trust_bundle_trust_signature_path
                                    )
                                )
                            if policy_trust_bundle_trust_root_config_path:
                                witness_set_policy_trust_bundle_trust_root_config = (
                                    load_witness_set_policy_trust_bundle_trust_root_config(
                                        policy_trust_bundle_trust_root_config_path
                                    )
                                )
                            if policy_trust_bundle_trust_root_state_path:
                                witness_set_policy_trust_bundle_trust_root_state = (
                                    policy_trust_bundle_trust_root_state_path
                                )
                            if policy_trust_bundle_trust_root_state_anchor_path:
                                witness_set_policy_trust_bundle_trust_root_state_anchor = (
                                    load_witness_set_policy_trust_bundle_trust_root_config_state_anchor(
                                        policy_trust_bundle_trust_root_state_anchor_path
                                    )
                                )
                            if policy_trust_bundle_trust_root_state_anchor_signature_path:
                                witness_set_policy_trust_bundle_trust_root_state_anchor_signature = (
                                    load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_signature(
                                        policy_trust_bundle_trust_root_state_anchor_signature_path
                                    )
                                )
                            if policy_trust_bundle_trust_root_state_anchor_state_path:
                                witness_set_policy_trust_bundle_trust_root_state_anchor_state = (
                                    policy_trust_bundle_trust_root_state_anchor_state_path
                                )
                            if policy_trust_bundle_trust_root_state_anchor_pin_policy_path:
                                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy = (
                                    load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy(
                                        policy_trust_bundle_trust_root_state_anchor_pin_policy_path
                                    )
                                )
                                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature = (
                                    load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_signature(
                                        policy_trust_bundle_trust_root_state_anchor_pin_policy_signature_path
                                    )
                                )
                                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state = (
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_path
                                )
                                if policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path:
                                    witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor = (
                                        load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor(
                                            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_path
                                        )
                                    )
                                    witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature = (
                                        load_witness_set_policy_trust_bundle_trust_root_config_state_anchor_pin_policy_state_anchor_signature(
                                            policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature_path
                                        )
                                    )
                                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state = (
                                    policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state_path
                                    or None
                                )
                            if (
                                not policy_trust_bundle_trust_root_state_path
                                and policy_trust_bundle_trust_root_public_key_paths
                            ):
                                witness_set_policy_trust_bundle_trust_root_keys = (
                                    load_witness_set_policy_trust_bundle_trust_root_public_keys(
                                        policy_trust_bundle_trust_root_public_key_paths
                                    )
                                )
                        witness_set_policy_trust_bundle_state = (
                            policy_trust_bundle_state_text or None
                        )
                else:
                    if not policy_path or not policy_public_key_path:
                        raise ValueError(
                            "--witness-set-policy and --witness-set-policy-public-key "
                            "must be provided together"
                        )
                    witness_set_policy = load_witness_set_policy_file(policy_path)
                    (
                        witness_set_policy_public_key,
                        witness_set_policy_public_key_id,
                    ) = anchor.load_log_public_key(policy_public_key_path)
                witness_set_policy_state = policy_state_text or None
        else:
            if witness_receipt_dir:
                raise ValueError("--witness-receipt-dir requires --witness-set-config")
            if (
                args.witness_set_policy.strip()
                or args.witness_set_policy_public_key.strip()
                or args.witness_set_policy_trust_config.strip()
                or args.witness_set_policy_state.strip()
                or args.witness_set_policy_trust_bundle.strip()
                or args.witness_set_policy_trust_bundle_public_key.strip()
                or args.witness_set_policy_trust_bundle_trust_config.strip()
                or args.witness_set_policy_trust_bundle_trust_config_signature.strip()
                or args.witness_set_policy_trust_bundle_trust_root_public_key
                or args.witness_set_policy_trust_bundle_trust_root_config.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_signature.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_state.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence.strip()
                or args.witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256.strip()
                or require_witness_set_policy_trust_bundle_trust_signature
                or require_active_witness_set_policy_trust_bundle_trust_root
                or args.witness_set_policy_trust_bundle_state.strip()
            ):
                raise ValueError(
                    "--witness-set-policy/--witness-set-policy-public-key/"
                    "--witness-set-policy-trust-config/--witness-set-policy-state/"
                    "--witness-set-policy-trust-bundle/--witness-set-policy-trust-bundle-public-key/"
                    "--witness-set-policy-trust-bundle-trust-config/"
                    "--witness-set-policy-trust-bundle-trust-config-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-public-key/"
                    "--witness-set-policy-trust-bundle-trust-root-config/"
                    "--witness-set-policy-trust-bundle-trust-root-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-signature/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-pin-policy-state-anchor-state/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-min-sequence/"
                    "--witness-set-policy-trust-bundle-trust-root-state-anchor-expect-sha256/"
                    "--require-signed-witness-set-policy-trust-bundle-trust-config/"
                    "--require-active-witness-set-policy-trust-bundle-trust-root/"
                    "--witness-set-policy-trust-bundle-state "
                    "require --witness-set-config"
                )
            if witness_url:
                if not args.witness_public_key.strip():
                    raise ValueError("--witness-url requires --witness-public-key")
                if not witness_id:
                    raise ValueError("--witness-url requires --witness-id")
                witness_public_key, witness_key_id = anchor.load_log_public_key(
                    args.witness_public_key.strip()
                )
            elif args.witness_public_key.strip() or witness_id:
                raise ValueError("--witness-public-key/--witness-id require --witness-url")
        app = AlertReceiverApp(
            public_key=public_key,
            public_key_id=public_key_id,
            receipt_key=receipt_key,
            receipt_key_id=receipt_key_id,
            ledger_path=ledger_path,
            checkpoint_path=checkpoint_path,
            receipt_dir=args.receipt_dir.strip() or None,
            bearer_token=bearer_token,
            max_body_bytes=args.max_body_bytes,
            lock_timeout=args.lock_timeout,
            witness_url=witness_url,
            witness_public_key=witness_public_key,
            witness_key_id=witness_key_id,
            witness_id=witness_id,
            witness_token=witness_token,
            witness_timeout=args.witness_timeout,
            witness_bootstrap=args.witness_bootstrap,
            witness_set=witness_set,
            witness_receipt_dir=witness_receipt_dir,
            witness_set_policy=witness_set_policy,
            witness_set_policy_public_key=witness_set_policy_public_key,
            witness_set_policy_public_key_id=witness_set_policy_public_key_id,
            witness_set_policy_trust=witness_set_policy_trust,
            witness_set_policy_state=witness_set_policy_state,
            witness_set_policy_trust_bundle=witness_set_policy_trust_bundle,
            witness_set_policy_trust_bundle_public_key=witness_set_policy_trust_bundle_public_key,
            witness_set_policy_trust_bundle_public_key_id=witness_set_policy_trust_bundle_public_key_id,
            witness_set_policy_trust_bundle_state=witness_set_policy_trust_bundle_state,
            witness_set_policy_trust_bundle_trust=witness_set_policy_trust_bundle_trust,
            witness_set_policy_trust_bundle_trust_signature=witness_set_policy_trust_bundle_trust_signature,
            witness_set_policy_trust_bundle_trust_root_keys=witness_set_policy_trust_bundle_trust_root_keys,
            witness_set_policy_trust_bundle_trust_root_config=witness_set_policy_trust_bundle_trust_root_config,
            witness_set_policy_trust_bundle_trust_root_state=(
                witness_set_policy_trust_bundle_trust_root_state or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor=(
                witness_set_policy_trust_bundle_trust_root_state_anchor or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_signature=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_signature
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_state=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_state
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature
                or None
            ),
            witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state=(
                witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state
                or None
            ),
            require_witness_set_policy_trust_bundle_trust_signature=require_witness_set_policy_trust_bundle_trust_signature,
            require_active_witness_set_policy_trust_bundle_trust_root=require_active_witness_set_policy_trust_bundle_trust_root,
            witness_set_policy_trust_bundle_trust_root_state_anchor_min_sequence=anchor_min_sequence_pin,
            witness_set_policy_trust_bundle_trust_root_state_anchor_expect_sha256=anchor_expect_sha256_pin,
        )
        server = make_http_server(host, port, app)
    except (ValueError, OSError) as exc:
        print(f"invalid monitor alert receiver configuration: {exc}", file=sys.stderr)
        return 2
    actual_host, actual_port = server.server_address[:2]
    print(
        json.dumps(
            {
                "status": "listening",
                "service_version": SERVICE_VERSION,
                "listen": f"{actual_host}:{actual_port}",
                "sender_key_id": public_key_id,
                "receiver_key_id": receipt_key_id,
                "ledger": str(app.ledger_path),
                "checkpoint": str(app.checkpoint_path),
                "witness_url": app.witness_url or None,
                "witness_id": app.witness_id or None,
                "witness_key_id": app.witness_key_id or None,
                "witness_mode": "quorum" if witness_set else ("single" if app.witness_url else "disabled"),
                "witness_quorum": witness_set["quorum"] if witness_set else (1 if app.witness_url else 0),
                "witness_total": witness_set["witness_total"] if witness_set else (1 if app.witness_url else 0),
                "witness_config": witness_set_config_path or None,
                "witness_receipt_dir": str(app.witness_receipt_dir) if app.witness_receipt_dir else None,
                "witness_set_policy_trust_config": args.witness_set_policy_trust_config.strip() or None,
                "witness_set_policy_trust_bundle_config": args.witness_set_policy_trust_bundle.strip() or None,
                "witness_set_policy_trust_bundle_public_key": args.witness_set_policy_trust_bundle_public_key.strip() or None,
                "witness_set_policy_trust_bundle_trust_config": args.witness_set_policy_trust_bundle_trust_config.strip() or None,
                "witness_set_policy_trust_bundle_trust_config_signature": args.witness_set_policy_trust_bundle_trust_config_signature.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_public_keys": [
                    item.strip()
                    for item in args.witness_set_policy_trust_bundle_trust_root_public_key
                ],
                "witness_set_policy_trust_bundle_trust_root_config": args.witness_set_policy_trust_bundle_trust_root_config.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state": args.witness_set_policy_trust_bundle_trust_root_state.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor": args.witness_set_policy_trust_bundle_trust_root_state_anchor.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_signature": args.witness_set_policy_trust_bundle_trust_root_state_anchor_signature.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_state": args.witness_set_policy_trust_bundle_trust_root_state_anchor_state.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_signature.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_signature.strip() or None,
                "witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state": args.witness_set_policy_trust_bundle_trust_root_state_anchor_pin_policy_state_anchor_state.strip() or None,
                "require_signed_witness_set_policy_trust_bundle_trust_config": bool(
                    require_witness_set_policy_trust_bundle_trust_signature
                ),
                "require_active_witness_set_policy_trust_bundle_trust_root": bool(
                    require_active_witness_set_policy_trust_bundle_trust_root
                ),
                "witness_set_policy": app.witness_set_policy_summary,
                "witness_set_policy_trust_bundle": app.witness_set_policy_trust_bundle_summary,
            },
            ensure_ascii=False,
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.2)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())