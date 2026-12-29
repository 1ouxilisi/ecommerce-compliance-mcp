#!/usr/bin/env python3
"""离线校验审计证据包（`GET /api/v1/audit/export` 返回的 bundle）。

可在不连接服务、不访问原审计目录的机器上运行：
  1. 校验 manifest 签名：HMAC-SHA256（配置 `AUDIT_HMAC_KEY`）或 Ed25519
     （配置审计签名私钥，验证只需公钥 / `--public-key`）；可用 `--revoked-key-id`
     传入已吊销的签名密钥 ID，命中时 manifest_signature=revoked 且校验失败；
     也可用 `--revocation-list` + `--revocation-public-key` 校验带签名的吊销列表并合并吊销集合；
  2. 重算全部链式条目的 `entry_hash`、`prev_hash` 与 `seq` 连续性；
  3. 对比 manifest 中的计数、首尾 seq、链头与分段统计；
  4. 可选 `--checkpoint` 校验外部留存的签名链头检查点，检测“审计+锚点+历史整体回滚到旧状态”；
  5. 输出机器可读 JSON，退出码 0=通过，1=校验失败，2=输入/参数错误。

HMAC / 未签名包只依赖标准库；Ed25519 验签需要 `cryptography` 包（服务端已依赖）。
Ed25519 验证只信任外部提供的公钥，不信任 bundle 内嵌的 `public_key`（必须与外部公钥一致）。

用法：
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json --hmac-key "$AUDIT_HMAC_KEY"
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json --public-key audit_signing_public.pem
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json --public-key old.pem --public-key new.pem
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json --public-key-dir ./trusted-public-keys
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json --public-key-dir ./trusted-public-keys --revoked-key-id ed25519:oldkeyid
  python scripts/verify_audit_bundle.py --bundle audit-bundle.json   # SHA-256 未签名包
  `--public-key` 可重复指定多个可信公钥（密钥轮换期间验证旧/新包）；`--public-key-dir` 读取目录内全部非隐藏文件。
  `--revoked-key-id` 可重复或逗号分隔；命中的已吊销密钥即使公钥仍可信也判定失败。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
MAX_ERRORS = 50


def _is_seq(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _canonical(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _compute_entry_hash(entry: dict[str, Any], algorithm: str, hmac_key: str = "") -> str:
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
    data = _canonical(payload).encode("utf-8")
    if algorithm == "hmac-sha256":
        return hmac.new(hmac_key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _compute_manifest_signature(manifest: dict[str, Any], hmac_key: str) -> str:
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    return hmac.new(
        hmac_key.encode("utf-8"), _canonical(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _load_ed25519_public_key(raw: str) -> Any:
    """加载 Ed25519 公钥：PEM 文本（SubjectPublicKeyInfo）或 base64 原始 32 字节。"""
    try:
        from cryptography.exceptions import InvalidSignature  # noqa: F401
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:  # pragma: no cover - 环境缺少依赖时给出明确错误
        raise ValueError("cryptography package is required to verify ed25519 bundles") from exc
    text = raw.strip()
    if "\\n" in text:
        text = text.replace("\\n", "\n")
    if "BEGIN" in text:
        key = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("public key must be an Ed25519 public key")
        return key
    try:
        key_bytes = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("ed25519 public key must be PEM or base64 raw 32 bytes") from exc
    if len(key_bytes) != 32:
        raise ValueError("ed25519 raw public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(key_bytes)


def _raw_public_key_b64(public_key: Any) -> str:
    from cryptography.hazmat.primitives import serialization

    return base64.b64encode(
        public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    ).decode("ascii")


def _verify_ed25519_manifest(manifest: dict[str, Any], signature: Any, public_key: Any) -> bool:
    from cryptography.exceptions import InvalidSignature

    if not isinstance(signature, str) or not signature:
        return False
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    try:
        signature_bytes = base64.b64decode(signature, validate=True)
        if len(signature_bytes) != 64:
            return False
        public_key.verify(signature_bytes, _canonical(unsigned).encode("utf-8"))
        return True
    except (InvalidSignature, ValueError, TypeError, binascii.Error):
        return False


def _parse_iso_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field} is required")
    try:
        parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be an ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include timezone")
    return parsed.astimezone(timezone.utc)


def _parse_signed_revocation_list(doc: Any, public_key: Any) -> dict[str, Any]:
    """校验离线吊销列表的 Ed25519 签名与字段，返回规范化结果。"""
    if not isinstance(doc, dict):
        raise ValueError("revocation list must be a JSON object")
    if doc.get("version") != 1:
        raise ValueError(f"unsupported revocation list format version: {doc.get('version')!r}")
    crl_version = doc.get("crl_version")
    if not isinstance(crl_version, int) or isinstance(crl_version, bool) or crl_version < 1:
        raise ValueError("crl_version must be a positive integer")
    issued_at = doc.get("issued_at")
    next_update = doc.get("next_update")
    issued_dt = _parse_iso_utc(issued_at, "issued_at")
    next_update_dt = _parse_iso_utc(next_update, "next_update")
    if next_update_dt <= issued_dt:
        raise ValueError("next_update must be after issued_at")
    raw_ids = doc.get("revoked_key_ids")
    if not isinstance(raw_ids, list):
        raise ValueError("revoked_key_ids must be an array")
    revoked: list[str] = []
    for index, item in enumerate(raw_ids, start=1):
        if not isinstance(item, str):
            raise ValueError(f"revoked key id #{index} must be a string")
        key_id = item.strip()
        if not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError(
                f"revoked key id must match [A-Za-z0-9._:-]{{1,128}}: {key_id!r}"
            )
        if key_id not in revoked:
            revoked.append(key_id)
    if doc.get("signature_algorithm") != "ed25519":
        raise ValueError("signature_algorithm must be ed25519")
    raw_authority = base64.b64decode(_raw_public_key_b64(public_key))
    derived_authority_id = f"ed25519:{hashlib.sha256(raw_authority).hexdigest()[:16]}"
    authority_key_id = doc.get("authority_key_id")
    if authority_key_id is not None:
        if not isinstance(authority_key_id, str) or authority_key_id != derived_authority_id:
            raise ValueError("authority_key_id does not match revocation public key")
    if not _verify_ed25519_manifest(doc, doc.get("signature"), public_key):
        raise ValueError("revocation list signature invalid")
    return {
        "version": crl_version,
        "issued_at": str(issued_at),
        "next_update": str(next_update),
        "issued_dt": issued_dt,
        "next_update_dt": next_update_dt,
        "revoked_key_ids": sorted(revoked),
    }


def _compute_anchor_hmac_signature(record: dict[str, Any], hmac_key: str) -> str:
    unsigned = {key: value for key, value in record.items() if key != "signature"}
    return hmac.new(
        hmac_key.encode("utf-8"), _canonical(unsigned).encode("utf-8"), hashlib.sha256
    ).hexdigest()


def _empty_anchor_check() -> dict[str, Any]:
    return {
        "provided": False,
        "anchor_valid": None,
        "anchor_reason": "not provided",
        "anchor_seq": None,
        "anchor_head_hash": None,
        "history_valid": None,
        "history_reason": "not provided",
        "history_entries": 0,
        "history_first_seq": None,
        "history_last_seq": None,
        "history_head_hash": None,
        "rollback_detected": False,
    }


def _verify_anchor_evidence(
    evidence: Any,
    *,
    manifest: dict[str, Any],
    result: dict[str, Any],
    algorithm: str,
    hmac_key: str,
    trusted_keys: list[tuple[Any, str]],
    revoked_ids: list[str],
    signature_algorithm: str,
    add_error: Any,
) -> dict[str, Any]:
    """离线重放证据包中的锚点与锚点历史原始证据，检出锚点/历史回滚与篡改。"""
    check = _empty_anchor_check()
    if evidence is None:
        return check
    check["provided"] = True
    if not isinstance(evidence, dict):
        add_error("anchor_evidence is not an object")
        check["anchor_valid"] = False
        check["anchor_reason"] = "malformed evidence"
        check["history_valid"] = False
        check["history_reason"] = "malformed evidence"
        return check

    anchor_configured = evidence.get("anchor_configured") is True
    anchor_exists = evidence.get("anchor_exists") is True
    anchor_obj = evidence.get("anchor")
    anchor_read_error = evidence.get("anchor_read_error") is True
    history_configured = evidence.get("history_configured") is True
    history_exists = evidence.get("history_exists") is True
    history_rows = evidence.get("history")
    history_parse_error = evidence.get("history_parse_error")
    history_read_error = evidence.get("history_read_error") is True

    anchor_valid: bool | None = None
    anchor_reason = "disabled"
    anchor_seq: int | None = None
    anchor_head: str | None = None
    history_valid: bool | None = None
    history_reason = "disabled"
    history_entries = 0
    history_first_seq: int | None = None
    history_last_seq: int | None = None
    history_head: str | None = None
    rollback_detected = False

    def fail_anchor(reason: str) -> None:
        nonlocal anchor_valid, anchor_reason
        anchor_valid = False
        anchor_reason = reason
        add_error(f"anchor evidence: {reason}")

    def fail_history(reason: str) -> None:
        nonlocal history_valid, history_reason
        history_valid = False
        history_reason = reason
        add_error(f"anchor history evidence: {reason}")

    # ---------- 当前锚点 ----------
    if not anchor_configured:
        if anchor_exists or anchor_obj is not None:
            fail_anchor("anchor evidence present but anchor not configured")
        else:
            anchor_valid = None
            anchor_reason = "disabled"
    elif anchor_read_error:
        fail_anchor("anchor read failed")
    elif not anchor_exists:
        if result["chained_entries"] == 0:
            anchor_valid = True
            anchor_reason = "empty"
        else:
            fail_anchor("anchor missing")
    elif not isinstance(anchor_obj, dict):
        fail_anchor("anchor invalid JSON")
    else:
        anchor_seq = anchor_obj.get("seq") if _is_seq(anchor_obj.get("seq")) else None
        anchor_head = anchor_obj.get("head_hash") if _is_hex64(anchor_obj.get("head_hash")) else None
        if anchor_seq is None or anchor_head is None:
            fail_anchor("anchor malformed")
        elif anchor_obj.get("algorithm") != algorithm:
            fail_anchor("anchor algorithm mismatch")
        else:
            anchor_sig_alg = anchor_obj.get("signature_algorithm")
            if anchor_sig_alg == "ed25519":
                key_id = anchor_obj.get("key_id")
                if isinstance(key_id, str) and key_id in revoked_ids:
                    fail_anchor("anchor signing key revoked")
                else:
                    anchor_public = anchor_obj.get("public_key")
                    matched_key: Any | None = None
                    for key_obj, key_b64 in trusted_keys:
                        if anchor_public == key_b64:
                            matched_key = key_obj
                            break
                    if matched_key is None:
                        fail_anchor(
                            "anchor signing key unavailable"
                            if not trusted_keys
                            else "anchor signing key mismatch"
                        )
                    elif not _verify_ed25519_manifest(
                        anchor_obj, anchor_obj.get("signature"), matched_key
                    ):
                        fail_anchor("anchor signature invalid")
            elif signature_algorithm == "ed25519":
                fail_anchor("anchor signature algorithm mismatch")
            elif signature_algorithm == "hmac-sha256":
                anchor_sig = anchor_obj.get("signature")
                if not _is_hex64(anchor_sig):
                    fail_anchor("anchor signature missing")
                elif not hmac.compare_digest(
                    _compute_anchor_hmac_signature(anchor_obj, hmac_key), str(anchor_sig)
                ):
                    fail_anchor("anchor signature invalid")
            elif anchor_sig_alg is not None:
                fail_anchor("anchor signing key unavailable")

            if anchor_valid is not False:
                audit_last_seq = result["last_seq"]
                if audit_last_seq is None or int(anchor_seq) > int(audit_last_seq):
                    fail_anchor("anchor ahead of audit head")
                elif int(anchor_seq) < int(audit_last_seq):
                    fail_anchor("anchor behind audit head")
                elif anchor_head != result["head_hash"]:
                    fail_anchor("anchor head mismatch")
                else:
                    anchor_valid = True
                    anchor_reason = "ok"

    # ---------- 锚点历史链 ----------
    if not history_configured:
        if history_exists or (isinstance(history_rows, list) and history_rows):
            fail_history("anchor history evidence present but anchor history not configured")
        else:
            history_valid = None
            history_reason = "disabled"
    elif history_read_error:
        fail_history("anchor history read failed")
    elif isinstance(history_parse_error, str) and history_parse_error:
        fail_history(history_parse_error)
    elif not history_exists:
        if result["chained_entries"] == 0 and not anchor_exists:
            history_valid = True
            history_reason = "empty"
        else:
            fail_history("anchor history missing")
    elif not isinstance(history_rows, list):
        fail_history("anchor history malformed")
    elif not history_rows:
        if result["chained_entries"] == 0 and not anchor_exists:
            history_valid = True
            history_reason = "empty"
        else:
            fail_history("anchor history empty")
    else:
        expected_history_seq = 1
        expected_prev_hash = GENESIS_HASH
        previous_anchor_seq: int | None = None
        last_anchor: dict[str, Any] | None = None
        line_error: str | None = None
        for index, row in enumerate(history_rows, start=1):
            if not isinstance(row, dict):
                line_error = f"anchor history malformed at line {index}"
                break
            if row.get("version") != 1:
                line_error = f"anchor history unsupported version at line {index}"
                break
            history_seq = row.get("history_seq")
            prev_hash = row.get("prev_hash")
            entry_hash = row.get("entry_hash")
            row_anchor = row.get("anchor")
            if not _is_seq(history_seq):
                line_error = f"anchor history invalid history_seq at line {index}"
                break
            if not _is_hex64(prev_hash):
                line_error = f"anchor history invalid prev_hash at line {index}"
                break
            if not _is_hex64(entry_hash):
                line_error = f"anchor history invalid entry_hash at line {index}"
                break
            if not isinstance(row_anchor, dict):
                line_error = f"anchor history malformed anchor at line {index}"
                break
            if int(history_seq) != expected_history_seq:
                line_error = (
                    f"anchor history seq mismatch at line {index}: "
                    f"expected {expected_history_seq}, got {history_seq}"
                )
                break
            if prev_hash != expected_prev_hash:
                line_error = f"anchor history prev_hash mismatch at line {index}"
                break
            expected_hash = _compute_entry_hash(row, algorithm, hmac_key)
            if not hmac.compare_digest(expected_hash, str(entry_hash)):
                line_error = f"anchor history entry_hash mismatch at line {index}"
                break
            row_anchor_seq = row_anchor.get("seq")
            row_anchor_head = row_anchor.get("head_hash")
            row_anchor_algorithm = row_anchor.get("algorithm")
            if (
                not _is_seq(row_anchor_seq)
                or not _is_hex64(row_anchor_head)
                or not isinstance(row_anchor_algorithm, str)
            ):
                line_error = f"anchor history malformed anchor at line {index}"
                break
            if row_anchor_algorithm != algorithm:
                line_error = f"anchor history algorithm mismatch at line {index}"
                break
            if previous_anchor_seq is not None and int(row_anchor_seq) != previous_anchor_seq + 1:
                line_error = (
                    f"anchor history anchor seq gap at line {index}: "
                    f"expected {previous_anchor_seq + 1}, got {row_anchor_seq}"
                )
                break
            previous_anchor_seq = int(row_anchor_seq)
            last_anchor = row_anchor
            history_entries += 1
            if history_first_seq is None:
                history_first_seq = int(row_anchor_seq)
            history_last_seq = int(row_anchor_seq)
            history_head = str(row_anchor_head)
            expected_history_seq += 1
            expected_prev_hash = str(entry_hash)

        if line_error is not None:
            fail_history(line_error)
        elif anchor_read_error:
            fail_history("anchor history cannot compare: anchor read failed")
        elif not anchor_exists:
            fail_history("anchor missing")
        elif not isinstance(anchor_obj, dict):
            fail_history("anchor invalid JSON")
        elif anchor_seq is None or anchor_head is None:
            fail_history("anchor malformed")
        elif history_last_seq is not None and anchor_seq is not None and history_last_seq > anchor_seq:
            rollback_detected = True
            fail_history("anchor rollback detected")
        elif history_last_seq is not None and anchor_seq is not None and history_last_seq < anchor_seq:
            fail_history("anchor history behind anchor")
        elif history_head != anchor_head:
            fail_history("anchor history head mismatch")
        elif last_anchor != anchor_obj:
            fail_history("anchor history tail mismatch")
        else:
            audit_last_seq = result["last_seq"]
            if audit_last_seq is None or (
                history_last_seq is not None and history_last_seq > int(audit_last_seq)
            ):
                fail_history("anchor history ahead of audit head")
            else:
                history_valid = True
                history_reason = "ok"

    check.update(
        {
            "anchor_valid": anchor_valid,
            "anchor_reason": anchor_reason,
            "anchor_seq": anchor_seq,
            "anchor_head_hash": anchor_head,
            "history_valid": history_valid,
            "history_reason": history_reason,
            "history_entries": history_entries,
            "history_first_seq": history_first_seq,
            "history_last_seq": history_last_seq,
            "history_head_hash": history_head,
            "rollback_detected": rollback_detected,
        }
    )

    # 与 manifest 中服务端评估摘要交叉核对（manifest 被 Ed25519/HMAC 签名时同步受保护）
    manifest_anchor = manifest.get("anchor")
    if isinstance(manifest_anchor, dict) and isinstance(anchor_obj, dict):
        if manifest_anchor.get("seq") != anchor_seq or manifest_anchor.get("head_hash") != anchor_head:
            add_error("manifest anchor mismatch with anchor_evidence")
    manifest_history = manifest.get("anchor_history")
    if isinstance(manifest_history, dict) and isinstance(history_rows, list):
        if manifest_history.get("entries") != history_entries:
            add_error(
                f"manifest anchor_history entries mismatch: offline={history_entries}, manifest={manifest_history.get('entries')!r}"
            )
        if manifest_history.get("last_seq") != history_last_seq:
            add_error(
                f"manifest anchor_history last_seq mismatch: offline={history_last_seq!r}, manifest={manifest_history.get('last_seq')!r}"
            )
        if manifest_history.get("head_hash") != history_head:
            add_error(
                f"manifest anchor_history head_hash mismatch: offline={history_head!r}, manifest={manifest_history.get('head_hash')!r}"
            )
    manifest_retention = manifest.get("retention")
    retention_evidence_exists = evidence.get("retention_manifest_exists") is True
    retention_evidence = evidence.get("retention_manifest")
    if isinstance(manifest_retention, dict) and manifest_retention.get("manifest_exists") is True:
        if evidence.get("retention_manifest_read_error") is True:
            add_error("retention manifest evidence read failed")
        elif not retention_evidence_exists or not isinstance(retention_evidence, dict):
            add_error("retention manifest evidence missing")
        else:
            for key in (
                "version",
                "algorithm",
                "retained_from_seq",
                "retained_from_prev_hash",
                "active_segments",
            ):
                if manifest_retention.get(key) != retention_evidence.get(key):
                    add_error(
                        f"manifest retention mismatch with retention_manifest evidence: {key}"
                    )
            for evidence_key, report_key in (
                ("policy_segments", "manifest_policy_segments"),
                ("policy_max_bytes", "manifest_policy_max_bytes"),
                ("retained_bytes", "retained_bytes"),
                ("policy_max_age_seconds", "manifest_policy_max_age_seconds"),
            ):
                if (
                    evidence_key in retention_evidence
                    or manifest_retention.get(report_key) is not None
                ):
                    if manifest_retention.get(report_key) != retention_evidence.get(
                        evidence_key
                    ):
                        add_error(
                            "manifest retention mismatch with retention_manifest evidence: "
                            f"{evidence_key}"
                        )
            retention_sig_alg = retention_evidence.get("signature_algorithm")
            if retention_sig_alg == "ed25519":
                retention_key_id = retention_evidence.get("key_id")
                if (
                    isinstance(retention_key_id, str)
                    and retention_key_id in revoked_ids
                ):
                    add_error("retention manifest signing key revoked")
                else:
                    retention_public = retention_evidence.get("public_key")
                    matched_key: Any | None = None
                    for key_obj, key_b64 in trusted_keys:
                        if retention_public == key_b64:
                            matched_key = key_obj
                            break
                    if matched_key is None:
                        add_error(
                            "retention manifest signing key unavailable"
                            if not trusted_keys
                            else "retention manifest signing key mismatch"
                        )
                    elif not _verify_ed25519_manifest(
                        retention_evidence,
                        retention_evidence.get("signature"),
                        matched_key,
                    ):
                        add_error("retention manifest signature invalid")
            elif signature_algorithm == "ed25519":
                add_error("retention manifest signature algorithm mismatch")
            elif signature_algorithm == "hmac-sha256":
                retention_sig = retention_evidence.get("signature")
                if not _is_hex64(retention_sig):
                    add_error("retention manifest signature missing")
                elif not hmac.compare_digest(
                    _compute_anchor_hmac_signature(retention_evidence, hmac_key),
                    str(retention_sig),
                ):
                    add_error("retention manifest signature invalid")
            elif retention_sig_alg is not None:
                add_error("retention manifest signing key unavailable")
    elif retention_evidence_exists or retention_evidence is not None:
        add_error("retention manifest evidence present but manifest retention reports none")
    return check


def _empty_checkpoint_check() -> dict[str, Any]:
    return {
        "provided": False,
        "valid": None,
        "reason": "not provided",
        "signature_algorithm": None,
        "signature_valid": None,
        "signature_required": False,
        "key_id": None,
        "checkpoint_generated_at": None,
        "checkpoint_last_seq": None,
        "checkpoint_head_hash": None,
        "checkpoint_checked_lines": None,
        "bundle_last_seq": None,
        "bundle_head_hash": None,
        "bundle_ahead": False,
        "matched_head_hash": None,
        "behind_checkpoint": False,
    }


def _unwrap_checkpoint(doc: Any) -> Any:
    if isinstance(doc, dict) and "checkpoint_version" not in doc:
        data = doc.get("data")
        if isinstance(data, dict) and data.get("checkpoint_version") == 1:
            return data
    return doc


def _verify_checkpoint(
    checkpoint: Any,
    *,
    result: dict[str, Any],
    entries: list[Any],
    hmac_key: str,
    trusted_keys: list[tuple[Any, str]],
    public_key_values: list[str],
    revoked_ids: list[str],
    require_signed: bool,
    add_error: Any,
) -> dict[str, Any]:
    check = _empty_checkpoint_check()
    check["provided"] = True
    check["signature_required"] = bool(require_signed)
    check["bundle_last_seq"] = result["last_seq"]
    check["bundle_head_hash"] = result["head_hash"]

    def fail(reason: str) -> dict[str, Any]:
        check["valid"] = False
        check["reason"] = reason
        add_error(f"checkpoint: {reason}")
        return check

    doc = _unwrap_checkpoint(checkpoint)
    if not isinstance(doc, dict):
        return fail("checkpoint malformed")
    if doc.get("checkpoint_version") != 1:
        return fail(f"unsupported checkpoint_version: {doc.get('checkpoint_version')!r}")
    if not isinstance(doc.get("generated_at"), str) or not isinstance(
        doc.get("generated_by"), str
    ):
        return fail("checkpoint generated metadata malformed")
    if not isinstance(doc.get("enabled"), bool):
        return fail("checkpoint enabled malformed")
    algorithm = doc.get("algorithm")
    if algorithm not in ("sha256", "hmac-sha256"):
        return fail(f"unsupported checkpoint algorithm: {algorithm!r}")
    for field in ("checked_lines", "chained_entries", "legacy_entries", "invalid_entries"):
        value = doc.get(field)
        if not isinstance(value, int) or isinstance(value, bool) or value < 0:
            return fail(f"checkpoint {field} malformed")
    cp_checked = int(doc["checked_lines"])
    cp_chained = int(doc["chained_entries"])
    cp_legacy = int(doc["legacy_entries"])
    cp_invalid = int(doc["invalid_entries"])
    if cp_checked < cp_chained + cp_legacy:
        return fail("checkpoint checked_lines malformed")
    cp_first = doc.get("first_seq")
    cp_last = doc.get("last_seq")
    cp_head = doc.get("head_hash")
    if cp_chained == 0:
        if cp_first is not None or cp_last is not None or cp_head is not None:
            return fail("checkpoint chain fields malformed")
    else:
        if (
            not _is_seq(cp_first)
            or not _is_seq(cp_last)
            or int(cp_last) < int(cp_first)
            or not _is_hex64(cp_head)
        ):
            return fail("checkpoint chain fields malformed")

    sig_alg = doc.get("signature_algorithm")
    check["signature_algorithm"] = sig_alg if isinstance(sig_alg, str) else None
    check["checkpoint_generated_at"] = doc.get("generated_at")
    check["checkpoint_last_seq"] = cp_last
    check["checkpoint_head_hash"] = cp_head
    check["checkpoint_checked_lines"] = cp_checked

    signature = doc.get("signature")
    if sig_alg == "ed25519":
        key_id = doc.get("key_id")
        check["key_id"] = key_id if isinstance(key_id, str) else None
        if isinstance(key_id, str) and key_id in revoked_ids:
            check["signature_valid"] = False
            return fail("checkpoint signing key revoked")
        effective_keys = list(trusted_keys)
        if not effective_keys and public_key_values:
            for raw_public_key in public_key_values:
                try:
                    loaded = _load_ed25519_public_key(raw_public_key)
                    loaded_b64 = _raw_public_key_b64(loaded)
                except Exception as exc:
                    check["signature_valid"] = False
                    return fail(f"invalid ed25519 public key: {exc}")
                if all(loaded_b64 != key_b64 for _, key_b64 in effective_keys):
                    effective_keys.append((loaded, loaded_b64))
        matched_key: Any | None = None
        checkpoint_public = doc.get("public_key")
        for loaded, loaded_b64 in effective_keys:
            if checkpoint_public == loaded_b64:
                matched_key = loaded
                break
        if matched_key is None:
            check["signature_valid"] = False
            return fail(
                "checkpoint signing key unavailable"
                if not effective_keys
                else "checkpoint signing key mismatch"
            )
        if not _verify_ed25519_manifest(doc, signature, matched_key):
            check["signature_valid"] = False
            return fail("checkpoint signature invalid")
        check["signature_valid"] = True
    elif sig_alg == "hmac-sha256":
        if not hmac_key:
            check["signature_valid"] = False
            return fail("checkpoint HMAC key required")
        if not _is_hex64(signature):
            check["signature_valid"] = False
            return fail("checkpoint signature missing")
        if not hmac.compare_digest(_compute_manifest_signature(doc, hmac_key), str(signature)):
            check["signature_valid"] = False
            return fail("checkpoint signature invalid")
        check["signature_valid"] = True
    elif sig_alg == "none":
        if signature not in (None, ""):
            check["signature_valid"] = False
            return fail("unexpected signature for unsigned checkpoint")
        check["signature_valid"] = None
        if require_signed:
            return fail("checkpoint signature required")
    else:
        check["signature_valid"] = False
        return fail(f"unsupported checkpoint signature_algorithm: {sig_alg!r}")

    if cp_invalid != 0:
        return fail(f"checkpoint reports invalid_entries={cp_invalid}")
    if doc["enabled"] != result["enabled"]:
        return fail("checkpoint enabled mismatch")
    if algorithm != result["algorithm"]:
        return fail("checkpoint algorithm mismatch")

    bundle_checked = int(result["checked_lines"])
    bundle_legacy = int(result["legacy_entries"])
    bundle_first = result["first_seq"]
    bundle_last = result["last_seq"]
    bundle_head = result["head_hash"]

    if cp_last is not None:
        if bundle_last is None:
            check["behind_checkpoint"] = True
            return fail(f"bundle behind checkpoint: seq none < {cp_last}")
        if bundle_last < cp_last:
            check["behind_checkpoint"] = True
            return fail(f"bundle behind checkpoint: seq {bundle_last} < {cp_last}")
        if bundle_last == cp_last:
            if bundle_head != cp_head:
                return fail(f"checkpoint head mismatch at seq {cp_last}")
            check["matched_head_hash"] = cp_head
        else:
            check["bundle_ahead"] = True
            matched_entry: dict[str, Any] | None = None
            for entry in entries:
                if isinstance(entry, dict) and entry.get("seq") == cp_last:
                    matched_entry = entry
                    break
            if matched_entry is None:
                return fail(f"bundle missing checkpoint seq {cp_last}")
            if matched_entry.get("entry_hash") != cp_head:
                return fail(f"checkpoint head mismatch at seq {cp_last}")
            check["matched_head_hash"] = cp_head
        if cp_first is not None and bundle_first != cp_first:
            return fail(
                f"checkpoint first_seq mismatch: bundle={bundle_first!r}, checkpoint={cp_first!r}"
            )

    if bundle_checked < cp_checked:
        check["behind_checkpoint"] = True
        return fail(f"bundle behind checkpoint: checked_lines {bundle_checked} < {cp_checked}")
    if bundle_legacy < cp_legacy:
        check["behind_checkpoint"] = True
        return fail(f"bundle behind checkpoint: legacy_entries {bundle_legacy} < {cp_legacy}")
    if cp_last is not None and bundle_last is not None:
        if bundle_last == cp_last:
            if bundle_checked != cp_checked:
                return fail(
                    f"checkpoint checked_lines mismatch: bundle={bundle_checked}, checkpoint={cp_checked}"
                )
        elif bundle_checked == cp_checked:
            return fail(
                f"checkpoint checked_lines mismatch: bundle={bundle_checked}, checkpoint={cp_checked}"
            )

    check["valid"] = True
    check["reason"] = "ok"
    return check


def _retention_origin_from_manifest(
    manifest: dict[str, Any], add_error: Any
) -> tuple[int, str]:
    """从 manifest.retention 提取离线链起点：保留清单存在时必须从基线 seq/prev_hash 开始。"""
    retention = manifest.get("retention")
    if retention is None:
        return 1, GENESIS_HASH
    if not isinstance(retention, dict):
        add_error("manifest retention malformed")
        return 1, GENESIS_HASH
    if retention.get("valid") is False:
        add_error(f"manifest retention reports invalid: {retention.get('reason')}")
        return 1, GENESIS_HASH
    if retention.get("manifest_exists") is not True:
        return 1, GENESIS_HASH
    retained_seq = retention.get("retained_from_seq")
    retained_prev = retention.get("retained_from_prev_hash")
    active_segments = retention.get("active_segments")
    if not _is_seq(retained_seq) or not _is_hex64(retained_prev):
        add_error("manifest retention baseline malformed")
        return 1, GENESIS_HASH
    if int(retained_seq) == 1 and retained_prev != GENESIS_HASH:
        add_error("manifest retention genesis prev_hash mismatch")
        return 1, GENESIS_HASH
    if (
        not isinstance(active_segments, list)
        or not active_segments
        or not all(isinstance(name, str) and name for name in active_segments)
        or len(set(active_segments)) != len(active_segments)
    ):
        add_error("manifest retention active_segments malformed")
        return 1, GENESIS_HASH
    segments = manifest.get("segments")
    if isinstance(segments, list):
        names = [seg.get("name") if isinstance(seg, dict) else None for seg in segments]
        if len(names) < len(active_segments) or names[: len(active_segments)] != active_segments:
            add_error("manifest retention active_segments mismatch with segments")
        if len(segments) not in (len(active_segments), len(active_segments) + 1):
            add_error("manifest segment_count incompatible with retention active_segments")
    return int(retained_seq), str(retained_prev)


def verify_bundle(
    bundle: Any,
    hmac_key: str = "",
    public_key: str | list[str] | tuple[str, ...] = "",
    revoked_key_ids: str | list[str] | tuple[str, ...] = (),
    revocation_list: dict[str, Any] | str | None = None,
    revocation_public_key: str = "",
    checkpoint: Any = None,
    require_signed_checkpoint: bool = False,
) -> dict[str, Any]:
    """校验审计证据包并返回报告；不抛异常（结构损坏也写入 errors）。

    public_key 可为单个 PEM/base64 字符串，或多个可信公钥字符串的列表；多个时按 manifest.public_key 匹配。
    revoked_key_ids 可为单个 key_id、key_id 列表或逗号分隔字符串；命中的 manifest key_id 判定为 revoked。
    revocation_list 可为已解析的 JSON 对象或 JSON 文本，配合 revocation_public_key 验证签名并合并吊销 ID。
    checkpoint 为可选的外部留存链头检查点（原始对象或 API 响应包装）；提供时验签并检测完整回滚。
    """
    if isinstance(public_key, str):
        public_key_values = [public_key] if public_key.strip() else []
    elif isinstance(public_key, (list, tuple)):
        public_key_values = [item for item in public_key if isinstance(item, str) and item.strip()]
    else:
        public_key_values = []
    if isinstance(revoked_key_ids, str):
        revoked_values = [revoked_key_ids]
    elif isinstance(revoked_key_ids, (list, tuple)):
        revoked_values = [item for item in revoked_key_ids if isinstance(item, str)]
    else:
        revoked_values = []
    revoked_ids: list[str] = []
    for raw_revoked in revoked_values:
        for part in raw_revoked.split(","):
            key_id = part.strip()
            if key_id and key_id not in revoked_ids:
                revoked_ids.append(key_id)
    result: dict[str, Any] = {
        "valid": False,
        "bundle_version": None,
        "generated_at": None,
        "generated_by": None,
        "algorithm": None,
        "signature_algorithm": None,
        "key_id": None,
        "trusted_key_count": 0,
        "revoked_key_count": len(revoked_ids),
        "key_revoked": False,
        "revocation_list_valid": None,
        "revocation_list_version": None,
        "revocation_list_expired": None,
        "manifest_signature": "not_checked",
        "enabled": None,
        "checked_lines": 0,
        "chained_entries": 0,
        "legacy_entries": 0,
        "invalid_entries": 0,
        "first_seq": None,
        "last_seq": None,
        "head_hash": None,
        "anchor_check": _empty_anchor_check(),
        "checkpoint_check": _empty_checkpoint_check(),
        "errors": [],
    }
    errors: list[str] = result["errors"]

    def add_error(message: str) -> None:
        if len(errors) < MAX_ERRORS:
            errors.append(message)

    if revocation_list is not None:
        result["revocation_list_valid"] = False
        try:
            if isinstance(revocation_list, str):
                try:
                    crl_doc = json.loads(revocation_list)
                except json.JSONDecodeError as exc:
                    raise ValueError("revocation list is not valid JSON") from exc
            elif isinstance(revocation_list, dict):
                crl_doc = revocation_list
            else:
                raise ValueError("revocation list must be a JSON object")
            if not revocation_public_key.strip():
                raise ValueError("revocation public key required to verify revocation list")
            authority_key = _load_ed25519_public_key(revocation_public_key)
            parsed_crl = _parse_signed_revocation_list(crl_doc, authority_key)
            result["revocation_list_version"] = parsed_crl["version"]
            expired = datetime.now(timezone.utc) > parsed_crl["next_update_dt"]
            result["revocation_list_expired"] = expired
            for key_id in parsed_crl["revoked_key_ids"]:
                if key_id not in revoked_ids:
                    revoked_ids.append(key_id)
            result["revoked_key_count"] = len(revoked_ids)
            if expired:
                add_error(f"revocation list expired at {parsed_crl['next_update']}")
            else:
                result["revocation_list_valid"] = True
        except Exception as exc:
            add_error(f"invalid revocation list: {exc}")

    if not isinstance(bundle, dict):
        add_error("bundle is not a JSON object")
        return result
    result["bundle_version"] = bundle.get("bundle_version")
    result["generated_at"] = bundle.get("generated_at")
    result["generated_by"] = bundle.get("generated_by")
    if bundle.get("bundle_version") != 1:
        add_error(f"unsupported bundle_version: {bundle.get('bundle_version')!r}")
    manifest = bundle.get("manifest")
    entries = bundle.get("entries")
    if not isinstance(manifest, dict):
        add_error("manifest is missing or not an object")
        return result
    if not isinstance(entries, list):
        add_error("entries is missing or not an array")
        return result
    if manifest.get("version") != 1:
        add_error(f"unsupported manifest version: {manifest.get('version')!r}")
    result["enabled"] = manifest.get("enabled")
    if "generated_by" in manifest and manifest.get("generated_by") != result["generated_by"]:
        add_error("generated_by mismatch between bundle and manifest")
    if "generated_at" in manifest and manifest.get("generated_at") != result["generated_at"]:
        add_error("generated_at mismatch between bundle and manifest")
    algorithm = manifest.get("algorithm")
    result["algorithm"] = algorithm
    if algorithm not in ("sha256", "hmac-sha256"):
        add_error(f"unsupported manifest algorithm: {algorithm!r}")
        return result

    declared_signature_algorithm = manifest.get("signature_algorithm")
    if declared_signature_algorithm is None:
        # v0.5.6 及更早版本没有独立字段：由链算法推导 manifest 签名方式
        signature_algorithm = "hmac-sha256" if algorithm == "hmac-sha256" else "none"
    elif declared_signature_algorithm in ("ed25519", "hmac-sha256", "none"):
        signature_algorithm = declared_signature_algorithm
    else:
        result["signature_algorithm"] = declared_signature_algorithm
        add_error(f"unsupported signature_algorithm: {declared_signature_algorithm!r}")
        return result
    result["signature_algorithm"] = signature_algorithm
    result["key_id"] = manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None

    signature = manifest.get("signature")
    trusted_keys: list[tuple[Any, str]] = []
    if signature_algorithm == "ed25519":
        manifest_key_id = result["key_id"]
        if manifest_key_id is not None and manifest_key_id in revoked_ids:
            result["manifest_signature"] = "revoked"
            result["key_revoked"] = True
            add_error(f"manifest key revoked: {manifest_key_id}")
        elif not public_key_values:
            result["manifest_signature"] = "missing_key"
            add_error("ed25519 public key required to verify ed25519 bundle")
        else:
            trusted_keys = []
            key_errors: list[str] = []
            seen_public: set[str] = set()
            for raw_public_key in public_key_values:
                try:
                    loaded = _load_ed25519_public_key(raw_public_key)
                    loaded_b64 = _raw_public_key_b64(loaded)
                except Exception as exc:
                    key_errors.append(f"invalid ed25519 public key: {exc}")
                    continue
                if loaded_b64 not in seen_public:
                    seen_public.add(loaded_b64)
                    trusted_keys.append((loaded, loaded_b64))
            result["trusted_key_count"] = len(trusted_keys)
            if key_errors:
                # 显式提供了畸形公钥文件时失败关闭，不静默忽略任何不可信输入
                result["manifest_signature"] = "invalid"
                for key_error in key_errors[:MAX_ERRORS]:
                    add_error(key_error)
            elif not trusted_keys:
                result["manifest_signature"] = "missing_key"
                add_error("ed25519 public key required to verify ed25519 bundle")
            else:
                manifest_public_key = manifest.get("public_key")
                matched_key: Any | None = None
                for loaded, loaded_b64 in trusted_keys:
                    if manifest_public_key == loaded_b64:
                        matched_key = loaded
                        break
                if matched_key is None:
                    result["manifest_signature"] = "invalid"
                    add_error("manifest public_key mismatch")
                elif _verify_ed25519_manifest(manifest, signature, matched_key):
                    result["manifest_signature"] = "valid"
                else:
                    result["manifest_signature"] = "invalid"
                    add_error("manifest signature invalid")
    elif signature_algorithm == "hmac-sha256":
        if algorithm != "hmac-sha256":
            add_error("signature_algorithm hmac-sha256 requires manifest algorithm hmac-sha256")
        if not hmac_key:
            result["manifest_signature"] = "missing_key"
            add_error("hmac key required to verify hmac-sha256 bundle")
            return result
        if not _is_hex64(signature):
            result["manifest_signature"] = "invalid"
            add_error("manifest signature missing or malformed")
        else:
            expected_signature = _compute_manifest_signature(manifest, hmac_key)
            if hmac.compare_digest(expected_signature, signature):
                result["manifest_signature"] = "valid"
            else:
                result["manifest_signature"] = "invalid"
                add_error("manifest signature invalid")
    else:
        if declared_signature_algorithm is not None and declared_signature_algorithm != "none":
            add_error("signature_algorithm is not none but manifest is unsigned")
        if signature not in (None, ""):
            result["manifest_signature"] = "invalid"
            add_error("unexpected manifest signature for unsigned bundle")
        else:
            result["manifest_signature"] = "unsigned"

    result["retention"] = manifest.get("retention")
    origin_seq, origin_prev_hash = _retention_origin_from_manifest(manifest, add_error)
    expected_seq: int | None = None
    expected_prev_hash: str | None = None
    invalid_entries = 0
    for index, entry in enumerate(entries, start=1):
        result["checked_lines"] += 1
        if not isinstance(entry, dict):
            invalid_entries += 1
            add_error(f"entry {index}: not a JSON object")
            continue

        chain_keys = {"seq", "prev_hash", "entry_hash"}
        present = chain_keys.intersection(entry.keys())
        if not present:
            result["legacy_entries"] += 1
            continue
        if len(present) != len(chain_keys):
            invalid_entries += 1
            add_error(f"entry {index}: incomplete chain fields")
            continue

        seq = entry.get("seq")
        prev_hash = entry.get("prev_hash")
        entry_hash = entry.get("entry_hash")
        meta_valid = True
        if not _is_seq(seq):
            invalid_entries += 1
            add_error(f"entry {index}: invalid seq")
            meta_valid = False
        if not _is_hex64(prev_hash):
            invalid_entries += 1
            add_error(f"entry {index}: invalid prev_hash")
            meta_valid = False
        if not _is_hex64(entry_hash):
            invalid_entries += 1
            add_error(f"entry {index}: invalid entry_hash")
            meta_valid = False
        if not meta_valid:
            continue

        expected_hash = _compute_entry_hash(entry, algorithm, hmac_key)
        if not hmac.compare_digest(expected_hash, entry_hash):
            invalid_entries += 1
            add_error(f"entry {index}: entry_hash mismatch")

        if expected_seq is None:
            if seq != origin_seq:
                invalid_entries += 1
                if origin_seq == 1:
                    add_error(f"entry {index}: chain does not start at seq 1")
                else:
                    add_error(f"entry {index}: chain does not start at retained seq {origin_seq}")
            if prev_hash != origin_prev_hash:
                invalid_entries += 1
                if origin_seq == 1:
                    add_error(f"entry {index}: genesis prev_hash mismatch")
                else:
                    add_error(f"entry {index}: retention baseline prev_hash mismatch")
        else:
            if seq != expected_seq:
                invalid_entries += 1
                add_error(f"entry {index}: seq gap: expected {expected_seq}, got {seq}")
            if prev_hash != expected_prev_hash:
                invalid_entries += 1
                add_error(f"entry {index}: prev_hash mismatch")

        result["chained_entries"] += 1
        if result["first_seq"] is None:
            result["first_seq"] = seq
        result["last_seq"] = seq
        result["head_hash"] = entry_hash
        expected_seq = int(seq) + 1
        expected_prev_hash = entry_hash

    result["invalid_entries"] = invalid_entries
    manifest_invalid = manifest.get("invalid_entries")
    if manifest_invalid != 0:
        add_error(f"manifest reports invalid_entries={manifest_invalid!r}")
    for field in (
        "checked_lines",
        "chained_entries",
        "legacy_entries",
        "first_seq",
        "last_seq",
        "head_hash",
    ):
        if manifest.get(field) != result[field]:
            add_error(
                f"manifest {field} mismatch: entries={result[field]!r}, manifest={manifest.get(field)!r}"
            )

    segments = manifest.get("segments")
    if not isinstance(segments, list):
        add_error("manifest segments is missing or not an array")
    else:
        if manifest.get("segment_count") != len(segments):
            add_error(
                f"manifest segment_count mismatch: segments={len(segments)}, manifest={manifest.get('segment_count')!r}"
            )
        segment_lines = 0
        for seg in segments:
            if not isinstance(seg, dict) or not isinstance(seg.get("lines"), int):
                add_error("manifest segment entry malformed")
                break
            segment_lines += int(seg["lines"])
        else:
            if segment_lines != result["checked_lines"]:
                add_error(
                    f"manifest segments lines mismatch: lines={segment_lines}, entries={result['checked_lines']}"
                )

    manifest_anchor = manifest.get("anchor")
    if isinstance(manifest_anchor, dict) and manifest_anchor.get("valid") is False:
        add_error(f"manifest anchor reports invalid: {manifest_anchor.get('reason')}")
    manifest_anchor_history = manifest.get("anchor_history")
    if isinstance(manifest_anchor_history, dict) and manifest_anchor_history.get("valid") is False:
        add_error(
            f"manifest anchor_history reports invalid: {manifest_anchor_history.get('reason')}"
        )
    result["anchor_check"] = _verify_anchor_evidence(
        bundle.get("anchor_evidence"),
        manifest=manifest,
        result=result,
        algorithm=algorithm,
        hmac_key=hmac_key,
        trusted_keys=trusted_keys,
        revoked_ids=revoked_ids,
        signature_algorithm=signature_algorithm,
        add_error=add_error,
    )
    if checkpoint is not None:
        result["checkpoint_check"] = _verify_checkpoint(
            checkpoint,
            result=result,
            entries=entries,
            hmac_key=hmac_key,
            trusted_keys=trusted_keys,
            public_key_values=public_key_values,
            revoked_ids=revoked_ids,
            require_signed=require_signed_checkpoint,
            add_error=add_error,
        )

    result["valid"] = len(errors) == 0
    return result


def verify_bundle_stream(
    path: str | os.PathLike[str],
    hmac_key: str = "",
    public_key: str | list[str] | tuple[str, ...] = "",
    revoked_key_ids: str | list[str] | tuple[str, ...] = (),
    revocation_list: dict[str, Any] | str | None = None,
    revocation_public_key: str = "",
    checkpoint: Any = None,
    require_signed_checkpoint: bool = False,
) -> dict[str, Any]:
    """流式校验 NDJSON 审计导出文件（`GET /api/v1/audit/export/stream`）。

    逐行读取并校验 header → entry* → manifest → anchor_evidence → end，
    内存只保留当前行与检查点目标条目，不随条目总量增长；缺少 header/manifest/
    anchor_evidence/end、end 标记不完整、entry_count 不一致、manifest 后追加条目
    或 end 后尾随数据均判定失败。
    """
    if isinstance(public_key, str):
        public_key_values = [public_key] if public_key.strip() else []
    elif isinstance(public_key, (list, tuple)):
        public_key_values = [item for item in public_key if isinstance(item, str) and item.strip()]
    else:
        public_key_values = []
    if isinstance(revoked_key_ids, str):
        revoked_values = [revoked_key_ids]
    elif isinstance(revoked_key_ids, (list, tuple)):
        revoked_values = [item for item in revoked_key_ids if isinstance(item, str)]
    else:
        revoked_values = []
    revoked_ids: list[str] = []
    for raw_revoked in revoked_values:
        for part in raw_revoked.split(","):
            key_id = part.strip()
            if key_id and key_id not in revoked_ids:
                revoked_ids.append(key_id)
    result: dict[str, Any] = {
        "valid": False,
        "bundle_version": None,
        "stream_version": None,
        "stream_complete": False,
        "entry_count": 0,
        "generated_at": None,
        "generated_by": None,
        "algorithm": None,
        "signature_algorithm": None,
        "key_id": None,
        "trusted_key_count": 0,
        "revoked_key_count": len(revoked_ids),
        "key_revoked": False,
        "revocation_list_valid": None,
        "revocation_list_version": None,
        "revocation_list_expired": None,
        "manifest_signature": "not_checked",
        "enabled": None,
        "checked_lines": 0,
        "chained_entries": 0,
        "legacy_entries": 0,
        "invalid_entries": 0,
        "first_seq": None,
        "last_seq": None,
        "head_hash": None,
        "anchor_check": _empty_anchor_check(),
        "checkpoint_check": _empty_checkpoint_check(),
        "errors": [],
    }
    errors: list[str] = result["errors"]

    def add_error(message: str) -> None:
        if len(errors) < MAX_ERRORS:
            errors.append(message)

    if revocation_list is not None:
        result["revocation_list_valid"] = False
        try:
            if isinstance(revocation_list, str):
                try:
                    crl_doc = json.loads(revocation_list)
                except json.JSONDecodeError as exc:
                    raise ValueError("revocation list is not valid JSON") from exc
            elif isinstance(revocation_list, dict):
                crl_doc = revocation_list
            else:
                raise ValueError("revocation list must be a JSON object")
            if not revocation_public_key.strip():
                raise ValueError("revocation public key required to verify revocation list")
            authority_key = _load_ed25519_public_key(revocation_public_key)
            parsed_crl = _parse_signed_revocation_list(crl_doc, authority_key)
            result["revocation_list_version"] = parsed_crl["version"]
            expired = datetime.now(timezone.utc) > parsed_crl["next_update_dt"]
            result["revocation_list_expired"] = expired
            for key_id in parsed_crl["revoked_key_ids"]:
                if key_id not in revoked_ids:
                    revoked_ids.append(key_id)
            result["revoked_key_count"] = len(revoked_ids)
            if expired:
                add_error(f"revocation list expired at {parsed_crl['next_update']}")
            else:
                result["revocation_list_valid"] = True
        except Exception as exc:
            add_error(f"invalid revocation list: {exc}")

    checkpoint_target_seq: int | None = None
    if checkpoint is not None:
        checkpoint_doc = _unwrap_checkpoint(checkpoint)
        if isinstance(checkpoint_doc, dict) and _is_seq(checkpoint_doc.get("last_seq")):
            checkpoint_target_seq = int(checkpoint_doc["last_seq"])

    header_seen = False
    manifest_seen = False
    manifest: dict[str, Any] | None = None
    anchor_seen = False
    anchor_evidence: Any = None
    end_seen = False
    entries_seen = 0
    invalid_entries = 0
    expected_seq: int | None = None
    expected_prev_hash: str | None = None
    first_chain_seq: int | None = None
    first_chain_prev_hash: str | None = None
    matched_entry: dict[str, Any] | None = None
    algorithm: str | None = None
    signature_algorithm = "none"
    trusted_keys: list[tuple[Any, str]] = []

    try:
        handle = Path(path).open("r", encoding="utf-8", errors="replace")
    except OSError as exc:
        add_error(f"failed to read bundle stream: {exc}")
        return result
    with handle:
        for line_no, raw_line in enumerate(handle, start=1):
            line = raw_line.strip()
            if not line:
                add_error(f"stream line {line_no}: empty line")
                continue
            if end_seen:
                add_error(f"stream line {line_no}: trailing data after end")
                break
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                add_error(f"stream line {line_no}: invalid JSON: {exc.msg}")
                continue
            if not isinstance(record, dict):
                add_error(f"stream line {line_no}: record is not a JSON object")
                continue
            record_type = record.get("type")
            if not header_seen:
                if record_type != "header":
                    add_error("stream header missing")
                    return result
                header_seen = True
                result["stream_version"] = record.get("stream_version")
                result["generated_at"] = record.get("generated_at")
                result["generated_by"] = record.get("generated_by")
                if record.get("stream_version") != 1:
                    add_error(f"unsupported stream_version: {record.get('stream_version')!r}")
                if not isinstance(record.get("generated_at"), str) or not record["generated_at"].strip():
                    add_error("stream header generated_at malformed")
                if not isinstance(record.get("generated_by"), str):
                    add_error("stream header generated_by malformed")
                header_algorithm = record.get("algorithm")
                if header_algorithm not in ("sha256", "hmac-sha256"):
                    add_error(f"unsupported stream header algorithm: {header_algorithm!r}")
                    return result
                algorithm = header_algorithm
                result["algorithm"] = algorithm
                continue
            if record_type == "header":
                add_error("duplicate stream header")
                continue
            if record_type == "entry":
                if manifest_seen:
                    add_error(f"stream entry after manifest at line {line_no}")
                    continue
                entries_seen += 1
                result["checked_lines"] += 1
                entry = record.get("entry")
                if not isinstance(entry, dict):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: not a JSON object")
                    continue
                if (
                    checkpoint_target_seq is not None
                    and matched_entry is None
                    and entry.get("seq") == checkpoint_target_seq
                ):
                    matched_entry = {
                        "seq": entry.get("seq"),
                        "entry_hash": entry.get("entry_hash"),
                    }
                chain_keys = {"seq", "prev_hash", "entry_hash"}
                present = chain_keys.intersection(entry.keys())
                if not present:
                    result["legacy_entries"] += 1
                    continue
                if len(present) != len(chain_keys):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: incomplete chain fields")
                    continue
                seq = entry.get("seq")
                prev_hash = entry.get("prev_hash")
                entry_hash = entry.get("entry_hash")
                meta_valid = True
                if not _is_seq(seq):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: invalid seq")
                    meta_valid = False
                if not _is_hex64(prev_hash):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: invalid prev_hash")
                    meta_valid = False
                if not _is_hex64(entry_hash):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: invalid entry_hash")
                    meta_valid = False
                if not meta_valid:
                    continue
                expected_hash = _compute_entry_hash(entry, algorithm or "sha256", hmac_key)
                if not hmac.compare_digest(expected_hash, entry_hash):
                    invalid_entries += 1
                    add_error(f"entry {entries_seen}: entry_hash mismatch")
                if expected_seq is None:
                    first_chain_seq = int(seq)
                    first_chain_prev_hash = prev_hash
                else:
                    if seq != expected_seq:
                        invalid_entries += 1
                        add_error(f"entry {entries_seen}: seq gap: expected {expected_seq}, got {seq}")
                    if prev_hash != expected_prev_hash:
                        invalid_entries += 1
                        add_error(f"entry {entries_seen}: prev_hash mismatch")
                result["chained_entries"] += 1
                if result["first_seq"] is None:
                    result["first_seq"] = seq
                result["last_seq"] = seq
                result["head_hash"] = entry_hash
                expected_seq = int(seq) + 1
                expected_prev_hash = entry_hash
                continue
            if record_type == "manifest":
                if manifest_seen:
                    add_error("duplicate stream manifest")
                    continue
                manifest_seen = True
                candidate = record.get("manifest")
                if not isinstance(candidate, dict):
                    add_error("manifest is missing or not an object")
                    continue
                manifest = candidate
                if manifest.get("version") != 1:
                    add_error(f"unsupported manifest version: {manifest.get('version')!r}")
                result["enabled"] = manifest.get("enabled")
                if "generated_by" in manifest and manifest.get("generated_by") != result["generated_by"]:
                    add_error("generated_by mismatch between header and manifest")
                if "generated_at" in manifest and manifest.get("generated_at") != result["generated_at"]:
                    add_error("generated_at mismatch between header and manifest")
                manifest_algorithm = manifest.get("algorithm")
                if manifest_algorithm not in ("sha256", "hmac-sha256"):
                    add_error(f"unsupported manifest algorithm: {manifest_algorithm!r}")
                    return result
                if manifest_algorithm != algorithm:
                    add_error(
                        f"algorithm mismatch between header ({algorithm}) and manifest ({manifest_algorithm})"
                    )
                declared_signature_algorithm = manifest.get("signature_algorithm")
                if declared_signature_algorithm is None:
                    signature_algorithm = "hmac-sha256" if algorithm == "hmac-sha256" else "none"
                elif declared_signature_algorithm in ("ed25519", "hmac-sha256", "none"):
                    signature_algorithm = declared_signature_algorithm
                else:
                    result["signature_algorithm"] = declared_signature_algorithm
                    add_error(f"unsupported signature_algorithm: {declared_signature_algorithm!r}")
                    return result
                result["signature_algorithm"] = signature_algorithm
                result["key_id"] = (
                    manifest.get("key_id") if isinstance(manifest.get("key_id"), str) else None
                )
                signature = manifest.get("signature")
                if signature_algorithm == "ed25519":
                    manifest_key_id = result["key_id"]
                    if manifest_key_id is not None and manifest_key_id in revoked_ids:
                        result["manifest_signature"] = "revoked"
                        result["key_revoked"] = True
                        add_error(f"manifest key revoked: {manifest_key_id}")
                    elif not public_key_values:
                        result["manifest_signature"] = "missing_key"
                        add_error("ed25519 public key required to verify ed25519 bundle")
                    else:
                        key_errors: list[str] = []
                        seen_public: set[str] = set()
                        for raw_public_key in public_key_values:
                            try:
                                loaded = _load_ed25519_public_key(raw_public_key)
                                loaded_b64 = _raw_public_key_b64(loaded)
                            except Exception as exc:
                                key_errors.append(f"invalid ed25519 public key: {exc}")
                                continue
                            if loaded_b64 not in seen_public:
                                seen_public.add(loaded_b64)
                                trusted_keys.append((loaded, loaded_b64))
                        result["trusted_key_count"] = len(trusted_keys)
                        if key_errors:
                            result["manifest_signature"] = "invalid"
                            for key_error in key_errors[:MAX_ERRORS]:
                                add_error(key_error)
                        elif not trusted_keys:
                            result["manifest_signature"] = "missing_key"
                            add_error("ed25519 public key required to verify ed25519 bundle")
                        else:
                            manifest_public_key = manifest.get("public_key")
                            matched_key: Any | None = None
                            for loaded, loaded_b64 in trusted_keys:
                                if manifest_public_key == loaded_b64:
                                    matched_key = loaded
                                    break
                            if matched_key is None:
                                result["manifest_signature"] = "invalid"
                                add_error("manifest public_key mismatch")
                            elif _verify_ed25519_manifest(manifest, signature, matched_key):
                                result["manifest_signature"] = "valid"
                            else:
                                result["manifest_signature"] = "invalid"
                                add_error("manifest signature invalid")
                elif signature_algorithm == "hmac-sha256":
                    if algorithm != "hmac-sha256":
                        add_error(
                            "signature_algorithm hmac-sha256 requires manifest algorithm hmac-sha256"
                        )
                    if not hmac_key:
                        result["manifest_signature"] = "missing_key"
                        add_error("hmac key required to verify hmac-sha256 bundle")
                        return result
                    if not _is_hex64(signature):
                        result["manifest_signature"] = "invalid"
                        add_error("manifest signature missing or malformed")
                    else:
                        expected_signature = _compute_manifest_signature(manifest, hmac_key)
                        if hmac.compare_digest(expected_signature, signature):
                            result["manifest_signature"] = "valid"
                        else:
                            result["manifest_signature"] = "invalid"
                            add_error("manifest signature invalid")
                else:
                    if declared_signature_algorithm is not None and declared_signature_algorithm != "none":
                        add_error("signature_algorithm is not none but manifest is unsigned")
                    if signature not in (None, ""):
                        result["manifest_signature"] = "invalid"
                        add_error("unexpected manifest signature for unsigned bundle")
                    else:
                        result["manifest_signature"] = "unsigned"

                result["retention"] = manifest.get("retention")
                origin_seq, origin_prev_hash = _retention_origin_from_manifest(
                    manifest, add_error
                )
                if first_chain_seq is not None:
                    if first_chain_seq != origin_seq:
                        invalid_entries += 1
                        if origin_seq == 1:
                            add_error("entry 1: chain does not start at seq 1")
                        else:
                            add_error(
                                f"entry 1: chain does not start at retained seq {origin_seq}"
                            )
                    if first_chain_prev_hash != origin_prev_hash:
                        invalid_entries += 1
                        if origin_seq == 1:
                            add_error("entry 1: genesis prev_hash mismatch")
                        else:
                            add_error("entry 1: retention baseline prev_hash mismatch")
                result["invalid_entries"] = invalid_entries
                manifest_invalid = manifest.get("invalid_entries")
                if manifest_invalid != 0:
                    add_error(f"manifest reports invalid_entries={manifest_invalid!r}")
                for field in (
                    "checked_lines",
                    "chained_entries",
                    "legacy_entries",
                    "first_seq",
                    "last_seq",
                    "head_hash",
                ):
                    if manifest.get(field) != result[field]:
                        add_error(
                            f"manifest {field} mismatch: entries={result[field]!r}, manifest={manifest.get(field)!r}"
                        )
                segments = manifest.get("segments")
                if not isinstance(segments, list):
                    add_error("manifest segments is missing or not an array")
                else:
                    if manifest.get("segment_count") != len(segments):
                        add_error(
                            f"manifest segment_count mismatch: segments={len(segments)}, manifest={manifest.get('segment_count')!r}"
                        )
                    segment_lines = 0
                    for seg in segments:
                        if not isinstance(seg, dict) or not isinstance(seg.get("lines"), int):
                            add_error("manifest segment entry malformed")
                            break
                        segment_lines += int(seg["lines"])
                    else:
                        if segment_lines != result["checked_lines"]:
                            add_error(
                                f"manifest segments lines mismatch: lines={segment_lines}, entries={result['checked_lines']}"
                            )
                manifest_anchor = manifest.get("anchor")
                if isinstance(manifest_anchor, dict) and manifest_anchor.get("valid") is False:
                    add_error(f"manifest anchor reports invalid: {manifest_anchor.get('reason')}")
                manifest_anchor_history = manifest.get("anchor_history")
                if (
                    isinstance(manifest_anchor_history, dict)
                    and manifest_anchor_history.get("valid") is False
                ):
                    add_error(
                        f"manifest anchor_history reports invalid: {manifest_anchor_history.get('reason')}"
                    )
                continue
            if record_type == "anchor_evidence":
                if not manifest_seen:
                    add_error(f"stream anchor_evidence before manifest at line {line_no}")
                    continue
                if anchor_seen:
                    add_error("duplicate stream anchor_evidence")
                    continue
                anchor_seen = True
                anchor_evidence = record.get("anchor_evidence")
                continue
            if record_type == "end":
                if not manifest_seen:
                    add_error("stream end before manifest")
                if end_seen:
                    add_error("duplicate stream end")
                    continue
                end_seen = True
                if record.get("complete") is not True:
                    add_error("stream end marker incomplete")
                else:
                    result["stream_complete"] = True
                if record.get("entry_count") != entries_seen:
                    add_error(
                        f"stream end entry_count mismatch: entries={entries_seen}, end={record.get('entry_count')!r}"
                    )
                continue
            add_error(f"stream line {line_no}: unknown record type {record_type!r}")

    if not header_seen:
        add_error("stream header missing")
    if not manifest_seen:
        add_error("stream manifest missing")
    if not anchor_seen:
        add_error("stream anchor_evidence missing")
    if not end_seen:
        add_error("stream end marker missing")
    result["entry_count"] = entries_seen
    result["invalid_entries"] = invalid_entries
    if isinstance(manifest, dict) and algorithm in ("sha256", "hmac-sha256"):
        result["anchor_check"] = _verify_anchor_evidence(
            anchor_evidence,
            manifest=manifest,
            result=result,
            algorithm=algorithm,
            hmac_key=hmac_key,
            trusted_keys=trusted_keys,
            revoked_ids=revoked_ids,
            signature_algorithm=signature_algorithm,
            add_error=add_error,
        )
    if checkpoint is not None:
        result["checkpoint_check"] = _verify_checkpoint(
            checkpoint,
            result=result,
            entries=[matched_entry] if matched_entry is not None else [],
            hmac_key=hmac_key,
            trusted_keys=trusted_keys,
            public_key_values=public_key_values,
            revoked_ids=revoked_ids,
            require_signed=require_signed_checkpoint,
            add_error=add_error,
        )
    result["valid"] = len(errors) == 0
    return result


def load_bundle(path: str | os.PathLike[str]) -> Any:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if (
        isinstance(doc, dict)
        and isinstance(doc.get("data"), dict)
        and isinstance(doc["data"].get("manifest"), dict)
        and "entries" in doc["data"]
    ):
        return doc["data"]
    return doc


def load_checkpoint(path: str | os.PathLike[str]) -> Any:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(doc, dict) and "checkpoint_version" not in doc:
        data = doc.get("data")
        if isinstance(data, dict) and data.get("checkpoint_version") == 1:
            return data
    return doc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="离线校验审计证据包")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--bundle",
        help="bundle JSON 文件路径（原始 bundle 或 API 响应包装均可）",
    )
    source.add_argument(
        "--bundle-stream",
        help="流式导出的 NDJSON 文件路径（GET /api/v1/audit/export/stream）；逐行校验且内存有界",
    )
    parser.add_argument(
        "--checkpoint",
        default="",
        help="外部留存的链头检查点 JSON 文件路径（GET /api/v1/audit/checkpoint 响应或原始对象）；提供时验签并检测完整回滚",
    )
    parser.add_argument(
        "--require-signed-checkpoint",
        action="store_true",
        help="要求 --checkpoint 带 Ed25519/HMAC 签名；拒绝 unsigned 检查点",
    )
    parser.add_argument(
        "--hmac-key",
        default=os.getenv("AUDIT_HMAC_KEY", ""),
        help="HMAC 密钥；省略时读取 AUDIT_HMAC_KEY 环境变量",
    )
    parser.add_argument(
        "--public-key",
        action="append",
        default=[],
        help="Ed25519 公钥文件路径（PEM 或 base64 原始 32 字节）；可重复指定多个公钥用于轮换/历史包验签",
    )
    parser.add_argument(
        "--public-key-dir",
        default="",
        help="可信公钥目录（读取其中全部非隐藏文件）；与 --public-key 可同时使用",
    )
    parser.add_argument(
        "--revoked-key-id",
        action="append",
        default=[],
        help="已吊销的 Ed25519 key_id；可重复或逗号分隔，命中时 manifest_signature=revoked 且校验失败",
    )
    parser.add_argument(
        "--revocation-list",
        default="",
        help="带 Ed25519 签名的吊销列表 JSON 文件路径；需同时提供 --revocation-public-key",
    )
    parser.add_argument(
        "--revocation-public-key",
        default="",
        help="吊销列表签发方 Ed25519 公钥文件路径（PEM 或 base64 原始 32 字节）",
    )
    parser.add_argument("--out", default="", help="可选：把校验报告另存为 JSON 文件")
    args = parser.parse_args(argv)
    bundle: Any = None
    if args.bundle:
        try:
            bundle = load_bundle(args.bundle)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"failed to load bundle: {exc}", file=sys.stderr)
            return 2
    else:
        try:
            with Path(args.bundle_stream).open("rb"):
                pass
        except OSError as exc:
            print(f"failed to load bundle stream: {exc}", file=sys.stderr)
            return 2
    checkpoint_doc: Any = None
    if args.checkpoint:
        try:
            checkpoint_doc = load_checkpoint(args.checkpoint)
        except (OSError, json.JSONDecodeError) as exc:
            print(f"failed to load checkpoint: {exc}", file=sys.stderr)
            return 2
    revoked_ids: list[str] = []
    for raw_revoked in args.revoked_key_id or []:
        for part in raw_revoked.split(","):
            key_id = part.strip()
            if not key_id:
                continue
            if not _KEY_ID_RE.fullmatch(key_id):
                print(f"invalid revoked key id: {key_id}", file=sys.stderr)
                return 2
            if key_id not in revoked_ids:
                revoked_ids.append(key_id)
    public_key_texts: list[str] = []
    for key_path in args.public_key or []:
        try:
            key_text = Path(key_path).read_text(encoding="utf-8")
        except OSError as exc:
            print(f"failed to load public key: {exc}", file=sys.stderr)
            return 2
        if key_text.strip():
            public_key_texts.append(key_text.strip())
    if args.public_key_dir:
        key_dir = Path(args.public_key_dir)
        try:
            if not key_dir.is_dir():
                raise NotADirectoryError(f"not a directory: {key_dir}")
            key_files = sorted(
                path for path in key_dir.iterdir() if path.is_file() and not path.name.startswith(".")
            )
        except OSError as exc:
            print(f"failed to load public key directory: {exc}", file=sys.stderr)
            return 2
        for key_file in key_files:
            try:
                key_text = key_file.read_text(encoding="utf-8")
            except OSError as exc:
                print(f"failed to load public key: {exc}", file=sys.stderr)
                return 2
            if key_text.strip():
                public_key_texts.append(key_text.strip())
    revocation_list_doc: Any = None
    if args.revocation_list:
        if not args.revocation_public_key:
            print("--revocation-public-key is required with --revocation-list", file=sys.stderr)
            return 2
        try:
            revocation_list_doc = json.loads(
                Path(args.revocation_list).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            print(f"failed to load revocation list: {exc}", file=sys.stderr)
            return 2
    revocation_public_text = ""
    if args.revocation_public_key:
        try:
            revocation_public_text = Path(args.revocation_public_key).read_text(
                encoding="utf-8"
            ).strip()
        except OSError as exc:
            print(f"failed to load revocation public key: {exc}", file=sys.stderr)
            return 2
    if args.bundle_stream:
        report = verify_bundle_stream(
            args.bundle_stream,
            hmac_key=args.hmac_key.strip(),
            public_key=public_key_texts,
            revoked_key_ids=revoked_ids,
            revocation_list=revocation_list_doc,
            revocation_public_key=revocation_public_text,
            checkpoint=checkpoint_doc,
            require_signed_checkpoint=args.require_signed_checkpoint,
        )
    else:
        report = verify_bundle(
            bundle,
            hmac_key=args.hmac_key.strip(),
            public_key=public_key_texts,
            revoked_key_ids=revoked_ids,
            revocation_list=revocation_list_doc,
            revocation_public_key=revocation_public_text,
            checkpoint=checkpoint_doc,
            require_signed_checkpoint=args.require_signed_checkpoint,
        )
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        try:
            Path(args.out).write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 2
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    sys.exit(main())