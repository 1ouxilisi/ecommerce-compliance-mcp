#!/usr/bin/env python3
"""FramePilot 外部透明日志时间戳锚定客户端与回执校验库（v0.5.42）。

背景：联合验证清单 v2 与采集器预检记录都留在本地文件系统内，攻击者若同时回滚
全部本地归档、镜像、锚点、钉扎状态、预检记录与审计日志到某个完整旧快照，离线
校验无法发现。本脚本把清单摘要提交到独立的只追加透明日志服务（参考实现见
``scripts/transparency_log_service.py``），取得由日志 Ed25519 私钥签名的：

- ``checkpoint``：日志树大小、Merkle 根与签名；
- ``receipt``：日志索引、叶子哈希、RFC 6962 风格 Merkle 包含证明与签名检查点；
- ``consistency``：两个历史树大小/根之间的 RFC 6962 一致性证明（v0.5.42），供
  多镜像检查点交叉监控校验较小树是否为较大树的前缀、检出 split-view 分叉。

命令行提供两个动作：

    submit  把联合验证清单 v2（或任意 JSON 声明）摘要提交到透明日志，校验回执后
            原子写出回执文件，并可选推进单调锚定状态文件；
    verify  离线校验回执签名、包含证明与声明摘要；可选 ``--url`` 向透明日志查询
            当前包含证明（检测日志是否仍保留该条目及是否已出现更新树大小），
            ``--require-current`` 要求回执树大小等于当前日志树大小，以发现把本地
            证据整体回滚到旧快照；``--state-file`` 要求单调状态与回执完全一致。

字段命名：验证清单 v2 的锚定目标摘要使用清单内的 ``manifest_sha256``（语义规范
摘要），不依赖文件缩进/键序；其它 JSON 声明使用整份文档规范 JSON 的 SHA-256。
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import json
import os
import re
import ssl
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

RECEIPT_VERSION = 1
RECEIPT_TYPE = "frame_pilot_external_timestamp_receipt"
CHECKPOINT_VERSION = 1
CHECKPOINT_TYPE = "frame_pilot_external_transparency_checkpoint"
LEAF_VERSION = 1
STATE_VERSION = 1
STATE_TYPE = "frame_pilot_external_anchor_state"
CONSISTENCY_VERSION = 1
CONSISTENCY_TYPE = "frame_pilot_transparency_consistency_proof"

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
LOG_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
STATEMENT_TYPE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
ISO_UTC_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$")
MAX_PROOF_LENGTH = 64

LEAF_FIELDS = frozenset(
    {
        "leaf_version",
        "log_id",
        "log_index",
        "statement_type",
        "statement_sha256",
        "logged_at",
    }
)
CHECKPOINT_FIELDS = frozenset(
    {
        "checkpoint_version",
        "checkpoint_type",
        "log_id",
        "tree_size",
        "root_hash",
        "issued_at",
        "signature_algorithm",
        "key_id",
        "signature",
    }
)
RECEIPT_FIELDS = frozenset(
    {
        "receipt_version",
        "receipt_type",
        "log_id",
        "log_index",
        "tree_size",
        "statement_type",
        "statement_sha256",
        "logged_at",
        "leaf",
        "leaf_hash",
        "inclusion_proof",
        "checkpoint",
        "receipt_sha256",
    }
)
STATE_FIELDS = frozenset(
    {
        "state_version",
        "state_type",
        "log_id",
        "key_id",
        "last_log_index",
        "last_tree_size",
        "last_logged_at",
        "last_statement_sha256",
        "last_receipt_sha256",
    }
)
CONSISTENCY_FIELDS = frozenset(
    {
        "consistency_version",
        "consistency_type",
        "log_id",
        "first_tree_size",
        "second_tree_size",
        "first_root_hash",
        "second_root_hash",
        "proof",
    }
)


class ExternalAnchorError(Exception):
    """外部透明日志锚定失败（网络、协议或校验错误）。"""


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def _parse_iso_utc(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not ISO_UTC_RE.fullmatch(value):
        raise ValueError(f"{field} must be strict UTC ISO-8601 ending with Z")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} is not a valid timestamp") from exc
    return parsed.astimezone(timezone.utc)


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# Ed25519 keys and checkpoint signatures
# ---------------------------------------------------------------------------


def _load_ed25519_public_key_text(text: str) -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:  # pragma: no cover - requirements include cryptography
        raise ValueError("cryptography package is required for Ed25519 verification") from exc
    raw = text.strip()
    if not raw:
        raise ValueError("public key is empty")
    try:
        key = serialization.load_pem_public_key(raw.encode("utf-8"))
    except Exception:
        try:
            key_bytes = base64.b64decode(raw, validate=True)
        except Exception as exc:
            raise ValueError("public key must be PEM or base64 raw 32 bytes") from exc
        if len(key_bytes) != 32:
            raise ValueError("ed25519 raw public key must be 32 bytes")
        return Ed25519PublicKey.from_public_bytes(key_bytes)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("public key must be an Ed25519 public key")
    return key


def load_log_public_key(path: str | Path) -> tuple[Any, str]:
    """读取外部透明日志 Ed25519 公钥，返回 (公钥对象, key_id)。"""
    key_path = Path(path).expanduser()
    try:
        text = key_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read external log public key: {exc}") from exc
    key = _load_ed25519_public_key_text(text)
    raw = _public_key_raw(key)
    return key, f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"


def _public_key_raw(key: Any) -> bytes:
    from cryptography.hazmat.primitives import serialization

    return key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def checkpoint_unsigned_payload(checkpoint: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in checkpoint.items() if k != "signature"}


def verify_checkpoint_signature(checkpoint: dict[str, Any], public_key: Any) -> bool:
    try:
        from cryptography.exceptions import InvalidSignature

        signature = base64.b64decode(checkpoint["signature"], validate=True)
        payload = _canonical_json(checkpoint_unsigned_payload(checkpoint)).encode("utf-8")
        public_key.verify(signature, payload)
        return True
    except (InvalidSignature, KeyError, ValueError, TypeError):
        return False
    except Exception:
        return False


# ---------------------------------------------------------------------------
# RFC 6962-style Merkle tree helpers
# ---------------------------------------------------------------------------


def leaf_hash(leaf: dict[str, Any]) -> str:
    return _sha256_hex(b"\x00" + _canonical_json(leaf).encode("utf-8"))


def _node_hash(left_hex: str, right_hex: str) -> str:
    return _sha256_hex(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex))


def merkle_root(leaf_hashes: list[str]) -> str:
    """计算叶哈希列表的 Merkle 树根（空树返回 SHA-256 空串）。"""
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()
    if len(leaf_hashes) == 1:
        return leaf_hashes[0]
    n = len(leaf_hashes)
    k = 1 << ((n - 1).bit_length() - 1)
    return _node_hash(merkle_root(leaf_hashes[:k]), merkle_root(leaf_hashes[k:]))


def inclusion_proof(leaf_hashes: list[str], index: int) -> list[str]:
    """生成 index 处叶子的包含证明（按 RFC 6962 递归顺序，低位兄弟在前）。"""
    n = len(leaf_hashes)
    if index < 0 or index >= n:
        raise ValueError(f"leaf index {index} out of range for tree size {n}")
    if n == 1:
        return []
    k = 1 << ((n - 1).bit_length() - 1)
    if index < k:
        return inclusion_proof(leaf_hashes[:k], index) + [merkle_root(leaf_hashes[k:])]
    return inclusion_proof(leaf_hashes[k:], index - k) + [merkle_root(leaf_hashes[:k])]


def verify_inclusion_proof(
    leaf_hash_hex: str, index: int, tree_size: int, proof: list[str], expected_root: str
) -> bool:
    if not _is_hex64(leaf_hash_hex) or not _is_hex64(expected_root):
        return False
    if not _is_int(index) or not _is_int(tree_size) or tree_size < 1:
        return False
    if index < 0 or index >= tree_size or not isinstance(proof, list) or len(proof) > MAX_PROOF_LENGTH:
        return False
    fn = index
    sn = tree_size - 1
    node = bytes.fromhex(leaf_hash_hex)
    for sibling in proof:
        if not _is_hex64(sibling) or sn == 0:
            return False
        sibling_bytes = bytes.fromhex(sibling)
        if fn % 2 == 1 or fn == sn:
            node = hashlib.sha256(b"\x01" + sibling_bytes + node).digest()
            while fn % 2 == 0 and fn != 0:
                fn //= 2
                sn //= 2
        else:
            node = hashlib.sha256(b"\x01" + node + sibling_bytes).digest()
        fn //= 2
        sn //= 2
    return sn == 0 and node.hex() == expected_root


def _consistency_subproof(m: int, leaf_hashes: list[str], complete: bool) -> list[str]:
    """RFC 6962 §2.1.2 SUBPROOF(m, D[n], b) 递归生成一致性证明。"""
    n = len(leaf_hashes)
    if m == n:
        return [] if complete else [merkle_root(leaf_hashes)]
    k = 1 << ((n - 1).bit_length() - 1)
    if m <= k:
        return _consistency_subproof(m, leaf_hashes[:k], complete) + [
            merkle_root(leaf_hashes[k:])
        ]
    return _consistency_subproof(m - k, leaf_hashes[k:], False) + [
        merkle_root(leaf_hashes[:k])
    ]


def consistency_proof(
    leaf_hashes: list[str], first_tree_size: int, second_tree_size: int
) -> list[str]:
    """生成 first_tree_size 树到 second_tree_size 树的 RFC 6962 一致性证明。"""
    if not _is_int(first_tree_size) or not _is_int(second_tree_size):
        raise ValueError("tree sizes must be integers")
    if first_tree_size < 0 or second_tree_size < 0:
        raise ValueError("tree sizes must be non-negative")
    if first_tree_size > second_tree_size:
        raise ValueError("first_tree_size must be <= second_tree_size")
    if second_tree_size > len(leaf_hashes):
        raise ValueError(
            f"second_tree_size {second_tree_size} exceeds available leaf count {len(leaf_hashes)}"
        )
    if not all(_is_hex64(item) for item in leaf_hashes[:second_tree_size]):
        raise ValueError("leaf hashes must be 64 lowercase hex characters")
    if first_tree_size == 0 or first_tree_size == second_tree_size:
        return []
    return _consistency_subproof(
        first_tree_size, leaf_hashes[:second_tree_size], True
    )


def verify_consistency_proof(
    first_tree_size: int,
    second_tree_size: int,
    first_root_hash: str,
    second_root_hash: str,
    proof: list[str],
) -> bool:
    """校验一致性证明：较小树根必须是较大树根对应 Merkle 树的前缀。"""
    if not _is_int(first_tree_size) or not _is_int(second_tree_size):
        return False
    if first_tree_size < 0 or second_tree_size < 0 or first_tree_size > second_tree_size:
        return False
    if not _is_hex64(first_root_hash) or not _is_hex64(second_root_hash):
        return False
    if not isinstance(proof, list) or len(proof) > MAX_PROOF_LENGTH:
        return False
    if not all(_is_hex64(item) for item in proof):
        return False
    empty_root = hashlib.sha256(b"").hexdigest()
    if first_tree_size == 0:
        if proof:
            return False
        if first_root_hash != empty_root:
            return False
        return second_tree_size > 0 or second_root_hash == empty_root
    if first_tree_size == second_tree_size:
        return proof == [] and first_root_hash == second_root_hash
    if not proof:
        return False

    fn = first_tree_size - 1
    sn = second_tree_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    remaining = list(proof)
    if fn == 0:
        fr = first_root_hash
    else:
        fr = remaining.pop(0)
    sr = fr
    for sibling in remaining:
        if sn == 0:
            return False
        if (fn & 1) or (fn == sn):
            fr = _node_hash(sibling, fr)
            sr = _node_hash(sibling, sr)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = _node_hash(sr, sibling)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == first_root_hash and sr == second_root_hash


def validate_consistency_document(doc: Any) -> dict[str, Any]:
    """严格校验一致性证明文档结构与基本自洽性（不核对检查点与密码学证明）。"""
    if not isinstance(doc, dict):
        raise ValueError("consistency proof must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(CONSISTENCY_FIELDS - fields)
    extra = sorted(fields - CONSISTENCY_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("consistency proof " + "; ".join(details))
    if doc["consistency_version"] != CONSISTENCY_VERSION:
        raise ValueError("unsupported consistency_version")
    if doc["consistency_type"] != CONSISTENCY_TYPE:
        raise ValueError("unsupported consistency_type")
    if not isinstance(doc["log_id"], str) or not LOG_ID_RE.fullmatch(doc["log_id"]):
        raise ValueError("consistency proof log_id malformed")
    if not _is_int(doc["first_tree_size"]) or doc["first_tree_size"] < 0:
        raise ValueError("consistency proof first_tree_size must be a non-negative integer")
    if not _is_int(doc["second_tree_size"]) or doc["second_tree_size"] < 0:
        raise ValueError("consistency proof second_tree_size must be a non-negative integer")
    if doc["first_tree_size"] > doc["second_tree_size"]:
        raise ValueError("consistency proof first_tree_size must be <= second_tree_size")
    if not _is_hex64(doc["first_root_hash"]):
        raise ValueError("consistency proof first_root_hash must be 64 lowercase hex characters")
    if not _is_hex64(doc["second_root_hash"]):
        raise ValueError("consistency proof second_root_hash must be 64 lowercase hex characters")
    proof = doc["proof"]
    if (
        not isinstance(proof, list)
        or len(proof) > MAX_PROOF_LENGTH
        or not all(_is_hex64(item) for item in proof)
    ):
        raise ValueError("consistency proof proof must be a list of 64-hex sibling hashes")
    return doc


def build_consistency_document(
    leaf_hashes: list[str],
    *,
    log_id: str,
    first_tree_size: int,
    second_tree_size: int,
) -> dict[str, Any]:
    """构造一致性证明文档（服务端内部使用）。"""
    if not isinstance(log_id, str) or not LOG_ID_RE.fullmatch(log_id):
        raise ValueError("log_id must match [A-Za-z0-9._:-]{1,128}")
    proof = consistency_proof(leaf_hashes, first_tree_size, second_tree_size)
    doc = {
        "consistency_version": CONSISTENCY_VERSION,
        "consistency_type": CONSISTENCY_TYPE,
        "log_id": log_id,
        "first_tree_size": first_tree_size,
        "second_tree_size": second_tree_size,
        "first_root_hash": merkle_root(leaf_hashes[:first_tree_size]),
        "second_root_hash": merkle_root(leaf_hashes[:second_tree_size]),
        "proof": proof,
    }
    return validate_consistency_document(doc)


def verify_consistency_document(
    doc: Any,
    *,
    expected_log_id: str,
    first_tree_size: int,
    first_root_hash: str,
    second_tree_size: int,
    second_root_hash: str,
) -> dict[str, Any]:
    """核对证明文档与两个已签名检查点的树大小/根，并校验密码学一致性证明。"""
    document = validate_consistency_document(doc)
    errors: list[str] = []
    if document["log_id"] != expected_log_id:
        errors.append(
            f"consistency proof log_id mismatch: expected {expected_log_id}, got {document['log_id']}"
        )
    if document["first_tree_size"] != first_tree_size:
        errors.append(
            "consistency proof first_tree_size mismatch: "
            f"expected {first_tree_size}, got {document['first_tree_size']}"
        )
    if document["second_tree_size"] != second_tree_size:
        errors.append(
            "consistency proof second_tree_size mismatch: "
            f"expected {second_tree_size}, got {document['second_tree_size']}"
        )
    if document["first_root_hash"] != first_root_hash:
        errors.append("consistency proof first_root_hash does not match signed checkpoint")
    if document["second_root_hash"] != second_root_hash:
        errors.append("consistency proof second_root_hash does not match signed checkpoint")
    proof_valid = verify_consistency_proof(
        first_tree_size,
        second_tree_size,
        first_root_hash,
        second_root_hash,
        document["proof"],
    )
    if not proof_valid:
        errors.append("consistency proof invalid")
    return {
        "valid": bool(proof_valid and not errors),
        "proof_valid": proof_valid,
        "consistency_sha256": _sha256_hex(_canonical_json(document).encode("utf-8")),
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Structure validation (malformed receipt => ValueError / exit code 2)
# ---------------------------------------------------------------------------


def validate_checkpoint_document(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("checkpoint must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(CHECKPOINT_FIELDS - fields)
    extra = sorted(fields - CHECKPOINT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("checkpoint " + "; ".join(details))
    if doc["checkpoint_version"] != CHECKPOINT_VERSION:
        raise ValueError("unsupported checkpoint_version")
    if doc["checkpoint_type"] != CHECKPOINT_TYPE:
        raise ValueError("unsupported checkpoint_type")
    if not isinstance(doc["log_id"], str) or not LOG_ID_RE.fullmatch(doc["log_id"]):
        raise ValueError("checkpoint log_id malformed")
    if not _is_int(doc["tree_size"]) or doc["tree_size"] < 0:
        raise ValueError("checkpoint tree_size must be a non-negative integer")
    if not _is_hex64(doc["root_hash"]):
        raise ValueError("checkpoint root_hash must be 64 lowercase hex characters")
    _parse_iso_utc(doc["issued_at"], "checkpoint issued_at")
    if doc["signature_algorithm"] != "ed25519":
        raise ValueError("checkpoint signature_algorithm must be ed25519")
    if not isinstance(doc["key_id"], str) or not KEY_ID_RE.fullmatch(doc["key_id"]):
        raise ValueError("checkpoint key_id malformed")
    if not isinstance(doc["signature"], str) or not doc["signature"]:
        raise ValueError("checkpoint signature missing")
    try:
        base64.b64decode(doc["signature"], validate=True)
    except Exception as exc:
        raise ValueError("checkpoint signature is not valid base64") from exc
    return doc


def validate_leaf_document(leaf: Any) -> dict[str, Any]:
    if not isinstance(leaf, dict):
        raise ValueError("leaf must be a JSON object")
    fields = set(leaf.keys())
    missing = sorted(LEAF_FIELDS - fields)
    extra = sorted(fields - LEAF_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("leaf " + "; ".join(details))
    if leaf["leaf_version"] != LEAF_VERSION:
        raise ValueError("unsupported leaf_version")
    if not isinstance(leaf["log_id"], str) or not LOG_ID_RE.fullmatch(leaf["log_id"]):
        raise ValueError("leaf log_id malformed")
    if not _is_int(leaf["log_index"]) or leaf["log_index"] < 0:
        raise ValueError("leaf log_index must be a non-negative integer")
    if not isinstance(leaf["statement_type"], str) or not STATEMENT_TYPE_RE.fullmatch(leaf["statement_type"]):
        raise ValueError("leaf statement_type malformed")
    if not _is_hex64(leaf["statement_sha256"]):
        raise ValueError("leaf statement_sha256 must be 64 lowercase hex characters")
    _parse_iso_utc(leaf["logged_at"], "leaf logged_at")
    return leaf


def _receipt_digest(doc: dict[str, Any]) -> str:
    unsigned = {k: v for k, v in doc.items() if k != "receipt_sha256"}
    return _sha256_hex(_canonical_json(unsigned).encode("utf-8"))


def validate_receipt_document(doc: Any) -> dict[str, Any]:
    """严格校验回执结构、字段自洽、散列与内嵌包含证明结构（不验签）。"""
    if not isinstance(doc, dict):
        raise ValueError("external anchor receipt must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(RECEIPT_FIELDS - fields)
    extra = sorted(fields - RECEIPT_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("external anchor receipt " + "; ".join(details))
    if doc["receipt_version"] != RECEIPT_VERSION:
        raise ValueError("unsupported receipt_version")
    if doc["receipt_type"] != RECEIPT_TYPE:
        raise ValueError("unsupported receipt_type")
    if not isinstance(doc["log_id"], str) or not LOG_ID_RE.fullmatch(doc["log_id"]):
        raise ValueError("receipt log_id malformed")
    if not _is_int(doc["log_index"]) or doc["log_index"] < 0:
        raise ValueError("receipt log_index must be a non-negative integer")
    if not _is_int(doc["tree_size"]) or doc["tree_size"] < 1:
        raise ValueError("receipt tree_size must be a positive integer")
    if doc["log_index"] >= doc["tree_size"]:
        raise ValueError("receipt log_index must be smaller than tree_size")
    if not isinstance(doc["statement_type"], str) or not STATEMENT_TYPE_RE.fullmatch(doc["statement_type"]):
        raise ValueError("receipt statement_type malformed")
    if not _is_hex64(doc["statement_sha256"]):
        raise ValueError("receipt statement_sha256 must be 64 lowercase hex characters")
    _parse_iso_utc(doc["logged_at"], "receipt logged_at")
    leaf = validate_leaf_document(doc["leaf"])
    if leaf["log_id"] != doc["log_id"]:
        raise ValueError("receipt leaf log_id does not match receipt")
    if leaf["log_index"] != doc["log_index"]:
        raise ValueError("receipt leaf log_index does not match receipt")
    if leaf["statement_type"] != doc["statement_type"]:
        raise ValueError("receipt leaf statement_type does not match receipt")
    if leaf["statement_sha256"] != doc["statement_sha256"]:
        raise ValueError("receipt leaf statement_sha256 does not match receipt")
    if leaf["logged_at"] != doc["logged_at"]:
        raise ValueError("receipt leaf logged_at does not match receipt")
    expected_leaf_hash = leaf_hash(leaf)
    if not _is_hex64(doc["leaf_hash"]) or doc["leaf_hash"] != expected_leaf_hash:
        raise ValueError("receipt leaf_hash does not match leaf")
    proof = doc["inclusion_proof"]
    if not isinstance(proof, list) or len(proof) > MAX_PROOF_LENGTH or not all(
        _is_hex64(item) for item in proof
    ):
        raise ValueError("receipt inclusion_proof must be a list of 64-hex sibling hashes")
    checkpoint = validate_checkpoint_document(doc["checkpoint"])
    if checkpoint["log_id"] != doc["log_id"]:
        raise ValueError("receipt checkpoint log_id does not match receipt")
    if checkpoint["tree_size"] != doc["tree_size"]:
        raise ValueError("receipt checkpoint tree_size does not match receipt")
    if not _is_hex64(doc["receipt_sha256"]):
        raise ValueError("receipt_sha256 must be 64 lowercase hex characters")
    computed = _receipt_digest(doc)
    if doc["receipt_sha256"] != computed:
        raise ValueError(f"receipt_sha256 mismatch: expected {computed}, got {doc['receipt_sha256']}")
    return doc


def load_receipt(path: str | Path) -> dict[str, Any]:
    receipt_path = Path(path).expanduser()
    try:
        raw = receipt_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read external anchor receipt: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in external anchor receipt: {exc.msg}") from exc
    return validate_receipt_document(doc)


# ---------------------------------------------------------------------------
# Receipt verification (offline / online / state)
# ---------------------------------------------------------------------------


def _validate_state_document(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise ValueError("external anchor state must be a JSON object")
    fields = set(doc.keys())
    missing = sorted(STATE_FIELDS - fields)
    extra = sorted(fields - STATE_FIELDS)
    if missing or extra:
        details = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("external anchor state " + "; ".join(details))
    if doc["state_version"] != STATE_VERSION:
        raise ValueError("unsupported external anchor state_version")
    if doc["state_type"] != STATE_TYPE:
        raise ValueError("unsupported external anchor state_type")
    if not isinstance(doc["log_id"], str) or not LOG_ID_RE.fullmatch(doc["log_id"]):
        raise ValueError("external anchor state log_id malformed")
    if not isinstance(doc["key_id"], str) or not KEY_ID_RE.fullmatch(doc["key_id"]):
        raise ValueError("external anchor state key_id malformed")
    if not _is_int(doc["last_log_index"]) or doc["last_log_index"] < 0:
        raise ValueError("external anchor state last_log_index must be non-negative")
    if not _is_int(doc["last_tree_size"]) or doc["last_tree_size"] < doc["last_log_index"] + 1:
        raise ValueError("external anchor state last_tree_size inconsistent")
    _parse_iso_utc(doc["last_logged_at"], "external anchor state last_logged_at")
    if not _is_hex64(doc["last_statement_sha256"]):
        raise ValueError("external anchor state last_statement_sha256 must be hex64")
    if not _is_hex64(doc["last_receipt_sha256"]):
        raise ValueError("external anchor state last_receipt_sha256 must be hex64")
    return doc


def load_state(path: str | Path) -> dict[str, Any]:
    state_path = Path(path).expanduser()
    try:
        raw = state_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read external anchor state: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in external anchor state: {exc.msg}") from exc
    return _validate_state_document(doc)


def _state_from_receipt(receipt: dict[str, Any]) -> dict[str, Any]:
    return {
        "state_version": STATE_VERSION,
        "state_type": STATE_TYPE,
        "log_id": receipt["log_id"],
        "key_id": receipt["checkpoint"]["key_id"],
        "last_log_index": receipt["log_index"],
        "last_tree_size": receipt["tree_size"],
        "last_logged_at": receipt["logged_at"],
        "last_statement_sha256": receipt["statement_sha256"],
        "last_receipt_sha256": receipt["receipt_sha256"],
    }


def _write_json_atomic(path: str | Path, payload: dict[str, Any]) -> None:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except OSError:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def validate_state_advance(state: dict[str, Any] | None, receipt: dict[str, Any]) -> None:
    if state is None:
        return
    checkpoint = receipt["checkpoint"]
    if state["log_id"] != receipt["log_id"]:
        raise ValueError(
            f"external anchor state log_id {state['log_id']} does not match receipt log_id {receipt['log_id']}"
        )
    if state["key_id"] != checkpoint["key_id"]:
        raise ValueError(
            f"external anchor state key_id {state['key_id']} does not match receipt key_id {checkpoint['key_id']}"
        )
    if receipt["log_index"] <= state["last_log_index"]:
        raise ValueError(
            "external anchor receipt replay detected: "
            f"index {receipt['log_index']} <= state last_log_index {state['last_log_index']}"
        )
    if receipt["tree_size"] < state["last_tree_size"]:
        raise ValueError(
            "external anchor receipt tree rollback detected: "
            f"tree_size {receipt['tree_size']} < state last_tree_size {state['last_tree_size']}"
        )


def _http_json(
    method: str,
    url: str,
    *,
    payload: dict[str, Any] | None = None,
    token: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    data = None
    headers = {"Accept": "application/json"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    context = ssl._create_unverified_context() if url.lower().startswith("https://") else None
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            body = response.read(1024 * 1024)
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(2048).decode("utf-8", errors="replace").strip()
        except Exception:
            detail = ""
        raise ExternalAnchorError(
            f"external anchor HTTP {exc.code}" + (f": {detail[:300]}" if detail else "")
        ) from exc
    except urllib.error.URLError as exc:
        raise ExternalAnchorError(f"external anchor request failed: {exc.reason}") from exc
    except OSError as exc:
        raise ExternalAnchorError(f"external anchor request failed: {exc}") from exc
    try:
        doc = json.loads(body.decode("utf-8"))
    except Exception as exc:
        raise ExternalAnchorError("external anchor returned non-JSON response") from exc
    if not isinstance(doc, dict):
        raise ExternalAnchorError("external anchor response must be a JSON object")
    return doc


def submit_statement(
    *,
    statement_sha256: str,
    statement_type: str,
    url: str,
    token: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    if not _is_hex64(statement_sha256):
        raise ValueError("statement_sha256 must be 64 lowercase hex characters")
    if not STATEMENT_TYPE_RE.fullmatch(statement_type):
        raise ValueError("statement_type malformed")
    endpoint = url.rstrip("/") + "/v1/log"
    doc = _http_json(
        "POST",
        endpoint,
        payload={"statement_sha256": statement_sha256, "statement_type": statement_type},
        token=token,
        timeout=timeout,
    )
    return validate_receipt_document(doc)


def fetch_checkpoint(url: str, *, token: str = "", timeout: float = 15.0) -> dict[str, Any]:
    doc = _http_json("GET", url.rstrip("/") + "/v1/checkpoint", token=token, timeout=timeout)
    return validate_checkpoint_document(doc)


def fetch_current_receipt(
    url: str, index: int, *, token: str = "", timeout: float = 15.0
) -> dict[str, Any]:
    doc = _http_json("GET", url.rstrip("/") + f"/v1/receipt/{index}", token=token, timeout=timeout)
    return validate_receipt_document(doc)


def fetch_consistency_proof(
    url: str,
    first_tree_size: int,
    second_tree_size: int,
    *,
    token: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """从透明日志服务拉取 [first_tree_size, second_tree_size] 一致性证明文档。"""
    if not _is_int(first_tree_size) or not _is_int(second_tree_size):
        raise ValueError("tree sizes must be integers")
    if first_tree_size < 0 or second_tree_size < 0 or first_tree_size > second_tree_size:
        raise ValueError("require 0 <= first_tree_size <= second_tree_size")
    endpoint = (
        url.rstrip("/")
        + f"/v1/consistency/{first_tree_size}/{second_tree_size}"
    )
    doc = _http_json("GET", endpoint, token=token, timeout=timeout)
    return validate_consistency_document(doc)


def verify_receipt_document(
    receipt: dict[str, Any],
    *,
    expected_statement_sha256: str,
    public_key_path: str | Path,
    expected_log_id: str | None = None,
    online_url: str | None = None,
    require_current: bool = False,
    state_path: str | Path | None = None,
    token: str = "",
    timeout: float = 15.0,
) -> dict[str, Any]:
    """校验回执（结构已校验）：签名、包含证明、摘要、可选在线当前证明与状态。"""
    receipt = validate_receipt_document(receipt)
    if not _is_hex64(expected_statement_sha256):
        raise ValueError("expected statement_sha256 must be 64 lowercase hex characters")
    public_key, derived_key_id = load_log_public_key(public_key_path)
    checkpoint = receipt["checkpoint"]
    errors: list[str] = []
    if checkpoint["key_id"] != derived_key_id:
        errors.append(
            f"checkpoint key_id {checkpoint['key_id']} does not match pinned public key key_id {derived_key_id}"
        )
    signature_valid = verify_checkpoint_signature(checkpoint, public_key)
    if not signature_valid:
        errors.append("checkpoint signature invalid")
    proof_valid = verify_inclusion_proof(
        receipt["leaf_hash"],
        receipt["log_index"],
        receipt["tree_size"],
        receipt["inclusion_proof"],
        checkpoint["root_hash"],
    )
    if not proof_valid:
        errors.append("inclusion proof does not match checkpoint root_hash")
    statement_matches = receipt["statement_sha256"] == expected_statement_sha256
    if not statement_matches:
        errors.append(
            f"statement_sha256 mismatch: expected {expected_statement_sha256}, got {receipt['statement_sha256']}"
        )
    if expected_log_id is not None and receipt["log_id"] != expected_log_id:
        errors.append(
            f"log_id mismatch: expected {expected_log_id}, got {receipt['log_id']}"
        )

    state_checked = False
    state_matches: bool | None = None
    if state_path is not None:
        try:
            state = load_state(state_path)
        except ValueError as exc:
            errors.append(f"external anchor state invalid: {exc}")
            state_checked = True
            state_matches = False
        else:
            state_checked = True
            state_matches = (
                state["log_id"] == receipt["log_id"]
                and state["key_id"] == checkpoint["key_id"]
                and state["last_log_index"] == receipt["log_index"]
                and state["last_tree_size"] == receipt["tree_size"]
                and state["last_statement_sha256"] == receipt["statement_sha256"]
                and state["last_receipt_sha256"] == receipt["receipt_sha256"]
            )
            if not state_matches:
                errors.append("external anchor state does not match receipt")

    online_checked = False
    current_tree_size: int | None = None
    current_root_hash: str | None = None
    current_matches = False
    online_errors: list[str] = []
    if online_url:
        online_checked = True
        try:
            current = fetch_current_receipt(
                online_url, receipt["log_index"], token=token, timeout=timeout
            )
        except (ExternalAnchorError, ValueError) as exc:
            online_errors.append(f"external anchor online check failed: {exc}")
        else:
            current_checkpoint = current["checkpoint"]
            current_tree_size = current["tree_size"]
            current_root_hash = current_checkpoint["root_hash"]
            if current_checkpoint["key_id"] != derived_key_id:
                online_errors.append(
                    "current receipt checkpoint key_id does not match pinned public key"
                )
            if not verify_checkpoint_signature(current_checkpoint, public_key):
                online_errors.append("current checkpoint signature invalid")
            if not verify_inclusion_proof(
                current["leaf_hash"],
                current["log_index"],
                current["tree_size"],
                current["inclusion_proof"],
                current_checkpoint["root_hash"],
            ):
                online_errors.append("current receipt inclusion proof invalid")
            if current["log_id"] != receipt["log_id"] or current["log_index"] != receipt["log_index"]:
                online_errors.append("current receipt does not match anchored log_id/log_index")
            if current["leaf_hash"] != receipt["leaf_hash"] or current["statement_sha256"] != receipt["statement_sha256"]:
                online_errors.append("current receipt leaf does not match original anchored leaf")
            if current["tree_size"] < receipt["tree_size"]:
                online_errors.append(
                    f"external log tree rollback detected: current tree_size {current['tree_size']} < receipt tree_size {receipt['tree_size']}"
                )
            current_matches = current["tree_size"] == receipt["tree_size"]
            if require_current and not current_matches:
                online_errors.append(
                    "external anchor receipt is stale: "
                    f"tree_size {receipt['tree_size']} != current tree size {current['tree_size']}"
                )
        errors.extend(online_errors)
    elif require_current:
        errors.append("--require-current requires --url online verification")

    valid = bool(
        signature_valid
        and proof_valid
        and statement_matches
        and not errors
        and (expected_log_id is None or receipt["log_id"] == expected_log_id)
        and (not require_current or current_matches)
    )
    return {
        "valid": valid,
        "receipt_version": receipt["receipt_version"],
        "receipt_sha256": receipt["receipt_sha256"],
        "log_id": receipt["log_id"],
        "key_id": checkpoint["key_id"],
        "log_index": receipt["log_index"],
        "tree_size": receipt["tree_size"],
        "statement_type": receipt["statement_type"],
        "statement_sha256": receipt["statement_sha256"],
        "logged_at": receipt["logged_at"],
        "leaf_hash": receipt["leaf_hash"],
        "checkpoint_tree_size": checkpoint["tree_size"],
        "checkpoint_root_hash": checkpoint["root_hash"],
        "checkpoint_issued_at": checkpoint["issued_at"],
        "checkpoint_signature_valid": signature_valid,
        "inclusion_proof_valid": proof_valid,
        "statement_matches": statement_matches,
        "online_checked": online_checked,
        "online_url": online_url,
        "current_tree_size": current_tree_size,
        "current_root_hash": current_root_hash,
        "current_matches": current_matches if online_checked else None,
        "require_current": bool(require_current),
        "state_checked": state_checked,
        "state_matches": state_matches,
        "errors": errors,
    }


# ---------------------------------------------------------------------------
# Statement digest resolution and subscription workflow
# ---------------------------------------------------------------------------


def resolve_statement_digest(statement_path: str | Path, statement_type: str) -> tuple[str, dict[str, Any]]:
    if not STATEMENT_TYPE_RE.fullmatch(statement_type):
        raise ValueError("statement_type malformed")
    path = Path(statement_path).expanduser()
    try:
        raw = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read statement file: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in statement file: {exc.msg}") from exc
    if not isinstance(doc, dict):
        raise ValueError("statement file must contain a JSON object")
    if statement_type == "frame_pilot_verification_manifest_v2":
        if doc.get("manifest_type") != "frame_pilot_signer_audit_verification_manifest":
            raise ValueError("statement file is not a FramePilot verification manifest")
        digest = doc.get("manifest_sha256")
        if not _is_hex64(digest):
            raise ValueError("verification manifest manifest_sha256 must be 64 lowercase hex")
    else:
        digest = _sha256_hex(_canonical_json(doc).encode("utf-8"))
    return digest, doc


def update_anchor_state(state_path: str | Path, receipt: dict[str, Any]) -> dict[str, Any]:
    target = Path(state_path).expanduser()
    existing: dict[str, Any] | None = None
    if target.exists():
        existing = load_state(target)
    validate_state_advance(existing, receipt)
    state = _state_from_receipt(receipt)
    _write_json_atomic(target, state)
    return state


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def _cmd_submit(args: argparse.Namespace) -> int:
    statement_path = args.statement_file.strip()
    url = args.url.strip()
    key_path = args.log_public_key.strip()
    if not statement_path or not url or not key_path:
        print("submit requires --statement-file, --url and --log-public-key", file=sys.stderr)
        return 2
    statement_type = args.statement_type.strip()
    try:
        digest, _ = resolve_statement_digest(statement_path, statement_type)
        public_key, derived_key_id = load_log_public_key(key_path)
    except ValueError as exc:
        print(f"invalid external anchor input: {exc}", file=sys.stderr)
        return 2
    token = args.token or os.environ.get("TRANSPARENCY_LOG_AUTH_TOKEN", "")
    expect_log_id = args.expect_log_id.strip() or None
    out_path = Path(args.out).expanduser()
    if out_path.exists() and not args.force:
        print(f"refusing to overwrite existing receipt without --force: {out_path}", file=sys.stderr)
        return 2
    state_path = args.state_file.strip()
    state_before: dict[str, Any] | None = None
    checkpoint_before: dict[str, Any] | None = None
    if state_path:
        try:
            state_before = load_state(state_path) if Path(state_path).expanduser().exists() else None
        except ValueError as exc:
            print(f"invalid external anchor state: {exc}", file=sys.stderr)
            return 2
        if state_before is not None:
            if state_before["key_id"] != derived_key_id:
                print("external anchor state key_id does not match pinned public key", file=sys.stderr)
                return 2
            if expect_log_id and state_before["log_id"] != expect_log_id:
                print("external anchor state log_id does not match --expect-log-id", file=sys.stderr)
                return 2
            try:
                checkpoint_before = fetch_checkpoint(url, token=token, timeout=args.timeout)
            except (ExternalAnchorError, ValueError) as exc:
                print(f"failed to fetch external anchor checkpoint: {exc}", file=sys.stderr)
                return 1
            if checkpoint_before["log_id"] != state_before["log_id"]:
                print("external anchor log_id mismatch against state", file=sys.stderr)
                return 1
            if checkpoint_before["key_id"] != derived_key_id:
                print("external anchor checkpoint key_id mismatch against pinned key", file=sys.stderr)
                return 1
            if not verify_checkpoint_signature(checkpoint_before, public_key):
                print("external anchor checkpoint signature invalid", file=sys.stderr)
                return 1
            if checkpoint_before["tree_size"] < state_before["last_tree_size"]:
                print(
                    "external anchor log rollback detected: "
                    f"current tree_size {checkpoint_before['tree_size']} < state {state_before['last_tree_size']}",
                    file=sys.stderr,
                )
                return 1
    try:
        receipt = submit_statement(
            statement_sha256=digest,
            statement_type=statement_type,
            url=url,
            token=token,
            timeout=args.timeout,
        )
    except (ExternalAnchorError, ValueError) as exc:
        print(f"failed to submit external anchor statement: {exc}", file=sys.stderr)
        return 1
    report = verify_receipt_document(
        receipt,
        expected_statement_sha256=digest,
        public_key_path=key_path,
        expected_log_id=expect_log_id,
        state_path=None,
        token=token,
        timeout=args.timeout,
    )
    if not report["valid"]:
        print(
            "external anchor receipt verification failed: " + "; ".join(report["errors"]),
            file=sys.stderr,
        )
        return 1
    if state_path:
        try:
            state_after = update_anchor_state(state_path, receipt)
        except (ValueError, OSError) as exc:
            print(f"external anchor state error: {exc}", file=sys.stderr)
            return 1
        report["state_advanced"] = True
        report["state_last_log_index"] = state_after["last_log_index"]
        report["state_last_tree_size"] = state_after["last_tree_size"]
    if out_path.exists() and not args.force:
        print(f"refusing to overwrite existing receipt: {out_path}", file=sys.stderr)
        return 2
    try:
        _write_json_atomic(out_path, receipt)
    except OSError as exc:
        print(f"failed to write receipt: {exc}", file=sys.stderr)
        return 1
    report["receipt_written"] = str(out_path)
    report["statement_sha256"] = digest
    report["key_id"] = derived_key_id
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out_report:
        try:
            Path(args.out_report).expanduser().write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 1
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    receipt_path = args.receipt.strip()
    key_path = args.log_public_key.strip()
    expected_sha = args.statement_sha256.strip()
    if not receipt_path or not key_path or not expected_sha:
        print(
            "verify requires --receipt, --statement-sha256 and --log-public-key",
            file=sys.stderr,
        )
        return 2
    if not _is_hex64(expected_sha):
        print("--statement-sha256 must be 64 lowercase hex characters", file=sys.stderr)
        return 2
    if args.require_current and not args.url.strip():
        print("--require-current requires --url", file=sys.stderr)
        return 2
    try:
        receipt = load_receipt(receipt_path)
        load_log_public_key(key_path)
    except ValueError as exc:
        print(f"invalid external anchor input: {exc}", file=sys.stderr)
        return 2
    token = args.token or os.environ.get("TRANSPARENCY_LOG_AUTH_TOKEN", "")
    try:
        report = verify_receipt_document(
            receipt,
            expected_statement_sha256=expected_sha,
            public_key_path=key_path,
            expected_log_id=args.expect_log_id.strip() or None,
            online_url=args.url.strip() or None,
            require_current=args.require_current,
            state_path=args.state_file.strip() or None,
            token=token,
            timeout=args.timeout,
        )
    except (ValueError, ExternalAnchorError) as exc:
        print(f"external anchor verification failed: {exc}", file=sys.stderr)
        return 1
    rendered = json.dumps(report, ensure_ascii=False, indent=2)
    print(rendered)
    if args.out:
        try:
            Path(args.out).expanduser().write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(f"failed to write report: {exc}", file=sys.stderr)
            return 1
    return 0 if report["valid"] else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="FramePilot 外部透明日志时间戳锚定客户端与回执校验"
    )
    subparsers = parser.add_subparsers(dest="action", required=True)

    submit = subparsers.add_parser("submit", help="提交声明摘要到外部透明日志并校验回执")
    submit.add_argument("--statement-file", required=True, help="待锚定的 JSON 文件（联合验证清单 v2 等）")
    submit.add_argument(
        "--statement-type",
        default="frame_pilot_verification_manifest_v2",
        help="声明类型（默认 frame_pilot_verification_manifest_v2）",
    )
    submit.add_argument("--url", required=True, help="外部透明日志服务基地址")
    submit.add_argument("--log-public-key", required=True, help="钉扎的透明日志 Ed25519 公钥 PEM 路径")
    submit.add_argument("--out", required=True, help="回执输出 JSON 路径")
    submit.add_argument("--state-file", default="", help="可选：单调锚定状态文件路径")
    submit.add_argument("--expect-log-id", default="", help="可选：期望的外部日志 log_id")
    submit.add_argument("--token", default="", help="可选：Bearer token（默认读取 TRANSPARENCY_LOG_AUTH_TOKEN）")
    submit.add_argument("--timeout", type=float, default=15.0, help="HTTP 超时秒数")
    submit.add_argument("--force", action="store_true", help="允许覆盖已有回执文件")
    submit.add_argument("--out-report", default="", help="可选：把提交校验报告写入文件")
    submit.set_defaults(func=_cmd_submit)

    verify = subparsers.add_parser("verify", help="校验外部透明日志回执（可离线/在线）")
    verify.add_argument("--receipt", required=True, help="外部锚定回执 JSON 路径")
    verify.add_argument("--statement-sha256", required=True, help="期望的声明摘要（64 位小写 hex）")
    verify.add_argument("--log-public-key", required=True, help="钉扎的透明日志 Ed25519 公钥 PEM 路径")
    verify.add_argument("--url", default="", help="可选：外部透明日志服务基地址，启用在线当前包含证明校验")
    verify.add_argument("--require-current", action="store_true", help="要求回执树大小等于在线日志当前树大小")
    verify.add_argument("--state-file", default="", help="可选：要求单调状态文件与回执完全一致")
    verify.add_argument("--expect-log-id", default="", help="可选：期望的外部日志 log_id")
    verify.add_argument("--token", default="", help="可选：Bearer token（默认读取 TRANSPARENCY_LOG_AUTH_TOKEN）")
    verify.add_argument("--timeout", type=float, default=15.0, help="HTTP 超时秒数")
    verify.add_argument("--out", default="", help="可选：把校验报告写入文件")
    verify.set_defaults(func=_cmd_verify)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())