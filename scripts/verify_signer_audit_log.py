#!/usr/bin/env python3
"""离线校验 FramePilot 外部签名器调用审计日志哈希链。

v0.5.35：除校验完整日志哈希链外，支持读取 witness.json / 外部锚点中签名的
审计日志前缀绑定字段（signer_call_audit_*），校验日志在指定记录数处的前缀
链头与签名绑定一致，覆盖整份日志被替换为另一条自洽哈希链的边界；仍可用
--expect-head / --expect-records 固定最终发布摘要。

v0.5.37：支持生成并校验“联合验证清单”（verification manifest）：把 witness
前缀绑定、anchor 前缀绑定与最终日志条数/链头固定在同一个带摘要的 JSON 清单
中，可用单条命令同时校验全部绑定与最终尾部；清单摘要用于完整性校验，不替代
witness/锚点自身的 Ed25519 签名。

v0.5.40：联合验证清单 v2 可嵌入采集器启动期绑定预检记录
（--preflight-record读取记录文件；--write-manifest --preflight-record 生成），
清单新增 preflight_record 块固定记录文件摘要、summary 摘要与完整预检摘要，
清单摘要覆盖该块；校验端除逐绑定前缀与最终尾部外，再按预检摘要 sources
逐条校验日志前缀并支持比对独立预检记录文件摘要。无预检记录时仍生成 v1 清单，
旧版 v1 清单校验行为与字段保持兼容；预检摘要要求 checked=true、计数一致且
consistency 全部为真，否则清单非法或失败关闭。

v0.5.41：支持把联合验证清单 v2 的 manifest_sha256 绑定到外部透明日志时间戳
回执（--external-anchor-receipt 配合 --external-anchor-public-key），单命令
同时校验清单、预检记录/绑定前缀与外部回执的 Ed25519 检查点签名、Merkle 包含
证明与声明摘要；可选 --external-anchor-url 在线查询当前包含证明、
--external-anchor-require-current 要求回执树大小等于日志当前树大小（发现整体
回滚旧快照），--external-anchor-state 要求单调锚定状态与回执一致。

v0.5.42：透明日志服务新增 RFC 6962 一致性证明接口，external_anchor 新增
一致性证明生成/校验与 CLI 共用库，transparency_log_monitor 提供多镜像检查点
交叉监控（同树不同根 split-view、不同树一致性证明、历史状态单调回滚检测）。
本脚本的联合验证与外部锚定回执语义保持不变，仅在文档中同步兼容说明。

v0.5.43：联合验证清单模式新增可选监控证明校验（--monitor-attestation 配合
--monitor-public-key，可选 --monitor-report 比对报告摘要）。校验监控证明的
Ed25519 签名、签名者 key_id、报告摘要与“有效且多镜像一致”声明；提供外部锚定
回执时，进一步要求监控证明与回执的 log_id、日志 key_id、最高树大小与根哈希
完全一致，把多镜像监控结果绑定到当前联合验证。
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import importlib.util
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

AUDIT_VERSION = 2
CHAIN_VERSION = 1
BINDING_VERSION = 1
BINDING_FIELDS = (
    "signer_call_audit_chain_version",
    "signer_call_audit_prefix_records",
    "signer_call_audit_prefix_head_hash",
)
VERIFICATION_MANIFEST_VERSION = 1
VERIFICATION_MANIFEST_PREFLIGHT_VERSION = 2
VERIFICATION_MANIFEST_TYPE = "frame_pilot_signer_audit_verification_manifest"
VERIFICATION_MANIFEST_BINDING_VERSION = 1
VERIFICATION_MANIFEST_FIELDS = frozenset(
    {
        "manifest_version",
        "manifest_type",
        "chain_version",
        "genesis_hash",
        "records",
        "chain_head_hash",
        "bindings",
        "manifest_sha256",
    }
)
VERIFICATION_MANIFEST_PREFLIGHT_FIELDS = frozenset(
    {
        "record_version",
        "record_file",
        "record_sha256",
        "summary_sha256",
        "summary",
    }
)
PREFLIGHT_RECORD_VERSION = 1
PREFLIGHT_RECORD_TYPE = "frame_pilot_signer_call_audit_binding_preflight"
PREFLIGHT_RECORD_FIELDS = frozenset(
    {"record_version", "record_type", "summary", "summary_sha256"}
)
PREFLIGHT_SUMMARY_FIELDS = frozenset(
    {"checked", "bindings_checked", "sources", "candidates", "consistency"}
)
PREFLIGHT_SOURCE_FIELDS = frozenset(
    {"source", "path", "records", "head_hash"}
)
PREFLIGHT_CANDIDATE_FIELDS = frozenset(
    {
        "kind",
        "role",
        "path",
        "status",
        "reason",
        "records",
        "head_hash",
        "binding_source",
    }
)
PREFLIGHT_CONSISTENCY_FIELDS = frozenset(
    {
        "witness_present",
        "witness_verified",
        "witness_legacy_unbound",
        "witness_missing",
        "anchor_present",
        "anchor_verified",
        "anchor_legacy_unbound",
        "anchor_missing",
        "witness_bindings_consistent",
        "anchor_bindings_consistent",
        "binding_presence_consistent",
        "anchor_witness_state_checked",
        "anchor_witness_state_consistent",
    }
)
PREFLIGHT_SOURCES = ("witness", "witness_anchor")
PREFLIGHT_CANDIDATE_STATUSES = (
    "verified",
    "legacy_unbound",
    "missing_witness",
    "missing_archive",
    "missing_anchor",
)
PREFLIGHT_KIND_ROLES = {
    "witness": ("primary", "mirror"),
    "witness_anchor": ("anchor",),
}
VERIFICATION_MANIFEST_BINDING_FIELDS = frozenset(
    {
        "binding_version",
        "source",
        "binding_file",
        "records",
        "head_hash",
    }
)
VERIFICATION_MANIFEST_SOURCES = ("witness", "witness_anchor")
ROLES = ("witness", "manifest", "anchor")
OUTCOMES = (
    "ok",
    "timeout",
    "os_error",
    "nonzero_exit",
    "empty_response",
    "invalid_json",
    "malformed_response",
    "unsupported_protocol",
    "denied_budget",
)
FIELDS = frozenset(
    {
        "audit_version",
        "recorded_at",
        "role",
        "operation",
        "outcome",
        "exit_code",
        "duration_ms",
        "key_id",
        "command",
        "prev_hash",
        "record_hash",
    }
)
GENESIS_HASH = "0" * 64
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
UTC_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)


def _canonical_json(payload: Any) -> str:
    return json.dumps(
        payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(HEX64_RE.fullmatch(value))


def _record_hash(record: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in record.items() if key != "record_hash"}
    return hashlib.sha256(_canonical_json(unsigned).encode("utf-8")).hexdigest()


def _validate_record(record: Any, index: int) -> str:
    if not isinstance(record, dict):
        raise ValueError(f"line {index}: record must be a JSON object")
    fields = set(record.keys())
    missing = sorted(FIELDS - fields)
    extra = sorted(fields - FIELDS)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError(f"line {index}: " + "; ".join(details))
    if record["audit_version"] != AUDIT_VERSION:
        raise ValueError(
            f"line {index}: unsupported audit_version: {record['audit_version']!r}"
        )
    recorded_at = record["recorded_at"]
    if not isinstance(recorded_at, str) or not UTC_TIMESTAMP_RE.fullmatch(recorded_at):
        raise ValueError(f"line {index}: recorded_at malformed")
    try:
        fmt = (
            "%Y-%m-%dT%H:%M:%S.%fZ"
            if "." in recorded_at
            else "%Y-%m-%dT%H:%M:%SZ"
        )
        datetime.strptime(recorded_at, fmt)
    except ValueError as exc:
        raise ValueError(f"line {index}: recorded_at malformed") from exc
    role = record["role"]
    if role not in ROLES:
        raise ValueError(f"line {index}: unsupported role: {role!r}")
    operation = record["operation"]
    if operation not in ("describe", "sign"):
        raise ValueError(f"line {index}: unsupported operation: {operation!r}")
    outcome = record["outcome"]
    if outcome not in OUTCOMES:
        raise ValueError(f"line {index}: unsupported outcome: {outcome!r}")
    exit_code = record["exit_code"]
    if exit_code is not None and not _is_int(exit_code):
        raise ValueError(f"line {index}: exit_code must be an integer or null")
    duration_ms = record["duration_ms"]
    if not _is_int(duration_ms) or duration_ms < 0:
        raise ValueError(f"line {index}: duration_ms must be a non-negative integer")
    key_id = record["key_id"]
    if key_id is not None and (
        not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id)
    ):
        raise ValueError(f"line {index}: key_id malformed")
    command = record["command"]
    if (
        not isinstance(command, str)
        or not command.strip()
        or "\n" in command
        or "\r" in command
    ):
        raise ValueError(f"line {index}: command malformed")
    if outcome == "denied_budget":
        if exit_code is not None:
            raise ValueError(
                f"line {index}: denied_budget record must have exit_code null"
            )
        if duration_ms != 0:
            raise ValueError(
                f"line {index}: denied_budget record must have duration_ms 0"
            )
        if key_id is not None:
            raise ValueError(
                f"line {index}: denied_budget record must have key_id null"
            )
    else:
        if operation == "describe":
            if key_id is not None:
                raise ValueError(
                    f"line {index}: describe record must have key_id null"
                )
        elif not isinstance(key_id, str) or not KEY_ID_RE.fullmatch(key_id):
            raise ValueError(f"line {index}: sign record key_id malformed")
        if outcome == "ok":
            if exit_code != 0:
                raise ValueError(f"line {index}: ok record must have exit_code 0")
        elif outcome == "nonzero_exit":
            if not _is_int(exit_code) or exit_code == 0:
                raise ValueError(
                    f"line {index}: nonzero_exit record must have non-zero exit_code"
                )
        elif outcome in ("timeout", "os_error"):
            if exit_code is not None:
                raise ValueError(
                    f"line {index}: {outcome} record must have exit_code null"
                )
        elif exit_code != 0:
            raise ValueError(
                f"line {index}: {outcome} record must have exit_code 0"
            )
    prev_hash = record["prev_hash"]
    if not _is_hex64(prev_hash):
        raise ValueError(
            f"line {index}: prev_hash must be 64 lowercase hex characters"
        )
    record_hash = record["record_hash"]
    if not _is_hex64(record_hash):
        raise ValueError(
            f"line {index}: record_hash must be 64 lowercase hex characters"
        )
    if record_hash != _record_hash(record):
        raise ValueError(f"line {index}: record_hash mismatch")
    return record_hash


def load_signing_binding(path: str | Path) -> tuple[int, str]:
    """从已签名 witness/锚点 JSON 读取审计前缀绑定字段并校验格式。"""
    binding_path = Path(path).expanduser()
    try:
        raw = binding_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read binding file: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"invalid JSON in binding file: {exc.msg}") from exc
    if not isinstance(doc, dict):
        raise ValueError("binding file must contain a JSON object")
    present = [field for field in BINDING_FIELDS if field in doc]
    if not present:
        raise ValueError("binding file does not bind signer call audit prefix")
    missing = [field for field in BINDING_FIELDS if field not in doc]
    if missing:
        raise ValueError("binding file missing fields: " + ", ".join(missing))
    if doc["signer_call_audit_chain_version"] != BINDING_VERSION:
        raise ValueError(
            "unsupported signer_call_audit_chain_version: "
            f"{doc['signer_call_audit_chain_version']!r}"
        )
    records = doc["signer_call_audit_prefix_records"]
    if not _is_int(records) or records < 0:
        raise ValueError(
            "signer_call_audit_prefix_records must be a non-negative integer"
        )
    head = doc["signer_call_audit_prefix_head_hash"]
    if not _is_hex64(head):
        raise ValueError(
            "signer_call_audit_prefix_head_hash must be 64 lowercase hex characters"
        )
    if records == 0 and head != GENESIS_HASH:
        raise ValueError(
            "signer_call_audit_prefix_head_hash must be genesis hash for zero records"
        )
    if records > 0 and head == GENESIS_HASH:
        raise ValueError(
            "signer_call_audit_prefix_head_hash cannot be genesis hash for non-zero records"
        )
    return records, head


def _load_external_anchor_module() -> Any:
    """按文件路径加载同目录 external_anchor.py（兼容直接执行与测试 importlib 加载）。"""
    module_name = "frame_pilot_external_anchor"
    if module_name in sys.modules:
        return sys.modules[module_name]
    module_path = Path(__file__).resolve().parent / "external_anchor.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ValueError("failed to load external_anchor.py module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _load_monitor_module() -> Any:
    """按文件路径加载同目录 transparency_log_monitor.py（用于监控证明校验）。"""
    module_name = "frame_pilot_transparency_log_monitor"
    if module_name in sys.modules:
        return sys.modules[module_name]
    script_dir = Path(__file__).resolve().parent
    if str(script_dir) not in sys.path:
        sys.path.insert(0, str(script_dir))
    module_path = script_dir / "transparency_log_monitor.py"
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise ValueError("failed to load transparency_log_monitor.py module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _verification_manifest_digest(doc: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in doc.items() if key != "manifest_sha256"}
    return hashlib.sha256(_canonical_json(unsigned).encode("utf-8")).hexdigest()


def _validate_preflight_summary(
    summary: Any,
    *,
    max_records: int | None = None,
) -> dict[str, Any]:
    """严格校验启动期预检摘要的结构、计数自洽性与成功标志。"""
    if not isinstance(summary, dict):
        raise ValueError("summary must be a JSON object")
    fields = set(summary.keys())
    missing = sorted(PREFLIGHT_SUMMARY_FIELDS - fields)
    extra = sorted(fields - PREFLIGHT_SUMMARY_FIELDS)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("summary " + "; ".join(details))
    if summary["checked"] is not True:
        raise ValueError("summary checked must be true")
    bindings_checked = summary["bindings_checked"]
    if not _is_int(bindings_checked) or bindings_checked < 1:
        raise ValueError("summary bindings_checked must be a positive integer")
    sources = summary["sources"]
    if not isinstance(sources, list) or not sources or len(sources) > 32:
        raise ValueError("summary sources must be a non-empty list")
    for index, source in enumerate(sources):
        if not isinstance(source, dict):
            raise ValueError(f"summary source {index} must be a JSON object")
        source_fields = set(source.keys())
        source_missing = sorted(PREFLIGHT_SOURCE_FIELDS - source_fields)
        source_extra = sorted(source_fields - PREFLIGHT_SOURCE_FIELDS)
        if source_missing or source_extra:
            details = []
            if source_missing:
                details.append("missing fields: " + ", ".join(source_missing))
            if source_extra:
                details.append("unexpected fields: " + ", ".join(source_extra))
            raise ValueError(f"summary source {index} " + "; ".join(details))
        if source["source"] not in PREFLIGHT_SOURCES:
            raise ValueError(
                f"summary source {index} unsupported source: {source['source']!r}"
            )
        source_path = source["path"]
        if (
            not isinstance(source_path, str)
            or not source_path.strip()
            or "\n" in source_path
            or "\r" in source_path
            or len(source_path) > 1024
        ):
            raise ValueError(f"summary source {index} path malformed")
        source_records = source["records"]
        if not _is_int(source_records) or source_records < 0:
            raise ValueError(
                f"summary source {index} records must be a non-negative integer"
            )
        source_head = source["head_hash"]
        if not _is_hex64(source_head):
            raise ValueError(
                f"summary source {index} head_hash must be 64 lowercase hex characters"
            )
        if source_records == 0 and source_head != GENESIS_HASH:
            raise ValueError(
                f"summary source {index} head_hash must be genesis hash for zero records"
            )
        if source_records > 0 and source_head == GENESIS_HASH:
            raise ValueError(
                f"summary source {index} head_hash cannot be genesis hash for non-zero records"
            )
        if max_records is not None and source_records > max_records:
            raise ValueError(
                f"summary source {index} records {source_records} exceeds manifest records {max_records}"
            )
    candidates = summary["candidates"]
    if not isinstance(candidates, list) or not candidates or len(candidates) > 32:
        raise ValueError("summary candidates must be a non-empty list")
    for index, candidate in enumerate(candidates):
        if not isinstance(candidate, dict):
            raise ValueError(f"summary candidate {index} must be a JSON object")
        candidate_fields = set(candidate.keys())
        candidate_missing = sorted(PREFLIGHT_CANDIDATE_FIELDS - candidate_fields)
        candidate_extra = sorted(candidate_fields - PREFLIGHT_CANDIDATE_FIELDS)
        if candidate_missing or candidate_extra:
            details = []
            if candidate_missing:
                details.append("missing fields: " + ", ".join(candidate_missing))
            if candidate_extra:
                details.append("unexpected fields: " + ", ".join(candidate_extra))
            raise ValueError(f"summary candidate {index} " + "; ".join(details))
        kind = candidate["kind"]
        role = candidate["role"]
        if kind not in PREFLIGHT_KIND_ROLES:
            raise ValueError(
                f"summary candidate {index} unsupported kind: {kind!r}"
            )
        if role not in PREFLIGHT_KIND_ROLES[kind]:
            raise ValueError(
                f"summary candidate {index} unsupported role {role!r} for kind {kind!r}"
            )
        status = candidate["status"]
        if status not in PREFLIGHT_CANDIDATE_STATUSES:
            raise ValueError(
                f"summary candidate {index} unsupported status: {status!r}"
            )
        candidate_path = candidate["path"]
        if (
            not isinstance(candidate_path, str)
            or not candidate_path.strip()
            or "\n" in candidate_path
            or "\r" in candidate_path
            or len(candidate_path) > 2048
        ):
            raise ValueError(f"summary candidate {index} path malformed")
        reason = candidate["reason"]
        if reason is not None and (
            not isinstance(reason, str) or "\n" in reason or len(reason) > 512
        ):
            raise ValueError(f"summary candidate {index} reason malformed")
        candidate_records = candidate["records"]
        candidate_head = candidate["head_hash"]
        binding_source = candidate["binding_source"]
        if status == "verified":
            if not _is_int(candidate_records) or candidate_records < 0:
                raise ValueError(
                    f"summary candidate {index} records must be a non-negative integer"
                )
            if not _is_hex64(candidate_head):
                raise ValueError(
                    f"summary candidate {index} head_hash must be 64 lowercase hex characters"
                )
            if candidate_records == 0 and candidate_head != GENESIS_HASH:
                raise ValueError(
                    f"summary candidate {index} head_hash must be genesis hash for zero records"
                )
            if candidate_records > 0 and candidate_head == GENESIS_HASH:
                raise ValueError(
                    f"summary candidate {index} head_hash cannot be genesis hash for non-zero records"
                )
            if (
                not isinstance(binding_source, str)
                or not binding_source.strip()
                or "\n" in binding_source
                or "\r" in binding_source
                or len(binding_source) > 1024
            ):
                raise ValueError(
                    f"summary candidate {index} binding_source malformed"
                )
        else:
            if (
                candidate_records is not None
                or candidate_head is not None
                or binding_source is not None
            ):
                raise ValueError(
                    f"summary candidate {index} non-verified fields must be null"
                )
    consistency = summary["consistency"]
    if not isinstance(consistency, dict):
        raise ValueError("summary consistency must be a JSON object")
    consistency_fields = set(consistency.keys())
    consistency_missing = sorted(PREFLIGHT_CONSISTENCY_FIELDS - consistency_fields)
    consistency_extra = sorted(consistency_fields - PREFLIGHT_CONSISTENCY_FIELDS)
    if consistency_missing or consistency_extra:
        details = []
        if consistency_missing:
            details.append("missing fields: " + ", ".join(consistency_missing))
        if consistency_extra:
            details.append("unexpected fields: " + ", ".join(consistency_extra))
        raise ValueError("summary consistency " + "; ".join(details))
    count_fields = (
        "witness_present",
        "witness_verified",
        "witness_legacy_unbound",
        "witness_missing",
        "anchor_present",
        "anchor_verified",
        "anchor_legacy_unbound",
        "anchor_missing",
        "anchor_witness_state_checked",
    )
    for field in count_fields:
        value = consistency[field]
        if not _is_int(value) or value < 0:
            raise ValueError(
                f"summary consistency {field} must be a non-negative integer"
            )
    for field in (
        "witness_bindings_consistent",
        "anchor_bindings_consistent",
        "binding_presence_consistent",
        "anchor_witness_state_consistent",
    ):
        if consistency[field] is not True:
            raise ValueError(f"summary consistency {field} must be true")
    witness_candidates = [
        c for c in candidates if c["kind"] == "witness"
    ]
    anchor_candidates = [
        c for c in candidates if c["kind"] == "witness_anchor"
    ]
    verified_witness = sum(
        1 for c in witness_candidates if c["status"] == "verified"
    )
    legacy_witness = sum(
        1 for c in witness_candidates if c["status"] == "legacy_unbound"
    )
    missing_witness_json = sum(
        1 for c in witness_candidates if c["status"] == "missing_witness"
    )
    missing_witness_archive = sum(
        1 for c in witness_candidates if c["status"] == "missing_archive"
    )
    verified_anchor = sum(
        1 for c in anchor_candidates if c["status"] == "verified"
    )
    legacy_anchor = sum(
        1 for c in anchor_candidates if c["status"] == "legacy_unbound"
    )
    missing_anchor = sum(
        1 for c in anchor_candidates if c["status"] == "missing_anchor"
    )
    if consistency["witness_verified"] != verified_witness:
        raise ValueError(
            "summary consistency witness_verified does not match candidates"
        )
    if consistency["witness_legacy_unbound"] != legacy_witness:
        raise ValueError(
            "summary consistency witness_legacy_unbound does not match candidates"
        )
    if consistency["witness_missing"] != missing_witness_archive:
        raise ValueError(
            "summary consistency witness_missing does not match candidates"
        )
    if consistency["witness_present"] != (
        verified_witness + legacy_witness + missing_witness_json
    ):
        raise ValueError(
            "summary consistency witness_present does not match candidates"
        )
    if consistency["anchor_verified"] != verified_anchor:
        raise ValueError(
            "summary consistency anchor_verified does not match candidates"
        )
    if consistency["anchor_legacy_unbound"] != legacy_anchor:
        raise ValueError(
            "summary consistency anchor_legacy_unbound does not match candidates"
        )
    if consistency["anchor_missing"] != missing_anchor:
        raise ValueError(
            "summary consistency anchor_missing does not match candidates"
        )
    if consistency["anchor_present"] != verified_anchor + legacy_anchor:
        raise ValueError(
            "summary consistency anchor_present does not match candidates"
        )
    if consistency["anchor_witness_state_checked"] != verified_anchor:
        raise ValueError(
            "summary consistency anchor_witness_state_checked does not match candidates"
        )
    source_witness = sum(
        1 for s in sources if s["source"] == "witness"
    )
    source_anchor = sum(
        1 for s in sources if s["source"] == "witness_anchor"
    )
    if source_witness != verified_witness or source_anchor != verified_anchor:
        raise ValueError(
            "summary sources do not match verified candidates"
        )
    if bindings_checked != len(sources):
        raise ValueError(
            "summary bindings_checked does not match sources length"
        )
    return summary


def validate_preflight_record(doc: Any) -> dict[str, Any]:
    """严格校验采集器启动期绑定预检记录文件结构。"""
    if not isinstance(doc, dict):
        raise ValueError("preflight record must contain a JSON object")
    fields = set(doc.keys())
    missing = sorted(PREFLIGHT_RECORD_FIELDS - fields)
    extra = sorted(fields - PREFLIGHT_RECORD_FIELDS)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("preflight record " + "; ".join(details))
    if doc["record_version"] != PREFLIGHT_RECORD_VERSION:
        raise ValueError(
            "unsupported preflight record_version: "
            f"{doc['record_version']!r}"
        )
    if doc["record_type"] != PREFLIGHT_RECORD_TYPE:
        raise ValueError(
            f"unsupported preflight record_type: {doc['record_type']!r}"
        )
    summary_sha256 = doc["summary_sha256"]
    if not _is_hex64(summary_sha256):
        raise ValueError(
            "preflight record summary_sha256 must be 64 lowercase hex characters"
        )
    try:
        _validate_preflight_summary(doc["summary"])
    except ValueError as exc:
        raise ValueError(f"preflight record {exc}") from exc
    computed = hashlib.sha256(
        _canonical_json(doc["summary"]).encode("utf-8")
    ).hexdigest()
    if summary_sha256 != computed:
        raise ValueError(
            f"preflight record summary_sha256 mismatch: expected {computed}, "
            f"got {summary_sha256}"
        )
    return doc


def load_preflight_record(path: str | Path) -> dict[str, Any]:
    """读取并严格校验独立预检记录文件。"""
    record_path = Path(path).expanduser()
    try:
        raw = record_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read preflight record: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON in preflight record: {exc.msg}"
        ) from exc
    return validate_preflight_record(doc)


def _preflight_record_digest(doc: dict[str, Any]) -> str:
    return hashlib.sha256(_canonical_json(doc).encode("utf-8")).hexdigest()


def _validate_manifest_preflight_block(
    block: Any,
    *,
    max_records: int | None = None,
) -> dict[str, Any]:
    if not isinstance(block, dict):
        raise ValueError("preflight_record must be a JSON object")
    fields = set(block.keys())
    missing = sorted(VERIFICATION_MANIFEST_PREFLIGHT_FIELDS - fields)
    extra = sorted(fields - VERIFICATION_MANIFEST_PREFLIGHT_FIELDS)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("preflight_record " + "; ".join(details))
    if block["record_version"] != PREFLIGHT_RECORD_VERSION:
        raise ValueError(
            "preflight_record unsupported record_version: "
            f"{block['record_version']!r}"
        )
    record_file = block["record_file"]
    if (
        not isinstance(record_file, str)
        or not record_file.strip()
        or "\n" in record_file
        or "\r" in record_file
        or len(record_file) > 1024
    ):
        raise ValueError("preflight_record record_file malformed")
    if not _is_hex64(block["record_sha256"]):
        raise ValueError(
            "preflight_record record_sha256 must be 64 lowercase hex characters"
        )
    if not _is_hex64(block["summary_sha256"]):
        raise ValueError(
            "preflight_record summary_sha256 must be 64 lowercase hex characters"
        )
    try:
        _validate_preflight_summary(
            block["summary"], max_records=max_records
        )
    except ValueError as exc:
        raise ValueError(f"preflight_record {exc}") from exc
    computed = hashlib.sha256(
        _canonical_json(block["summary"]).encode("utf-8")
    ).hexdigest()
    if block["summary_sha256"] != computed:
        raise ValueError(
            f"preflight_record summary_sha256 mismatch: expected {computed}, "
            f"got {block['summary_sha256']}"
        )
    return block


def build_preflight_manifest_record(
    record_doc: dict[str, Any],
    record_file: str | Path,
) -> dict[str, Any]:
    """把预检记录文件转为可嵌入联合验证清单 v2 的块。"""
    validate_preflight_record(record_doc)
    document = Path(record_file).expanduser()
    block = {
        "record_version": PREFLIGHT_RECORD_VERSION,
        "record_file": str(document),
        "record_sha256": _preflight_record_digest(record_doc),
        "summary_sha256": record_doc["summary_sha256"],
        "summary": copy.deepcopy(record_doc["summary"]),
    }
    return _validate_manifest_preflight_block(block)


def validate_verification_manifest(doc: Any) -> dict[str, Any]:
    """严格校验联合验证清单结构、边界与摘要完整性。"""
    if not isinstance(doc, dict):
        raise ValueError("verification manifest must contain a JSON object")
    version = doc.get("manifest_version")
    expected_fields = VERIFICATION_MANIFEST_FIELDS
    if version == VERIFICATION_MANIFEST_PREFLIGHT_VERSION:
        expected_fields = VERIFICATION_MANIFEST_FIELDS | {"preflight_record"}
    fields = set(doc.keys())
    missing = sorted(expected_fields - fields)
    extra = sorted(fields - expected_fields)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise ValueError("verification manifest " + "; ".join(details))
    if version not in (
        VERIFICATION_MANIFEST_VERSION,
        VERIFICATION_MANIFEST_PREFLIGHT_VERSION,
    ):
        raise ValueError(f"unsupported manifest_version: {version!r}")
    if doc["manifest_type"] != VERIFICATION_MANIFEST_TYPE:
        raise ValueError(f"unsupported manifest_type: {doc['manifest_type']!r}")
    if doc["chain_version"] != CHAIN_VERSION:
        raise ValueError(f"unsupported chain_version: {doc['chain_version']!r}")
    if doc["genesis_hash"] != GENESIS_HASH:
        raise ValueError("genesis_hash must be the 64-zero genesis hash")
    records = doc["records"]
    if not _is_int(records) or records < 0:
        raise ValueError("records must be a non-negative integer")
    chain_head = doc["chain_head_hash"]
    if not _is_hex64(chain_head):
        raise ValueError("chain_head_hash must be 64 lowercase hex characters")
    if records == 0 and chain_head != GENESIS_HASH:
        raise ValueError("chain_head_hash must be genesis hash for zero records")
    if records > 0 and chain_head == GENESIS_HASH:
        raise ValueError("chain_head_hash cannot be genesis hash for non-zero records")
    bindings = doc["bindings"]
    if not isinstance(bindings, list) or not bindings:
        raise ValueError("bindings must be a non-empty list")
    if len(bindings) > len(VERIFICATION_MANIFEST_SOURCES):
        raise ValueError(
            f"bindings must contain at most {len(VERIFICATION_MANIFEST_SOURCES)} entries"
        )
    seen_sources: set[str] = set()
    for index, binding in enumerate(bindings):
        if not isinstance(binding, dict):
            raise ValueError(f"binding {index} must be a JSON object")
        binding_fields = set(binding.keys())
        binding_missing = sorted(VERIFICATION_MANIFEST_BINDING_FIELDS - binding_fields)
        binding_extra = sorted(binding_fields - VERIFICATION_MANIFEST_BINDING_FIELDS)
        if binding_missing or binding_extra:
            details = []
            if binding_missing:
                details.append("missing fields: " + ", ".join(binding_missing))
            if binding_extra:
                details.append("unexpected fields: " + ", ".join(binding_extra))
            raise ValueError(
                f"binding {index} " + "; ".join(details)
            )
        if binding["binding_version"] != VERIFICATION_MANIFEST_BINDING_VERSION:
            raise ValueError(
                f"binding {index} unsupported binding_version: "
                f"{binding['binding_version']!r}"
            )
        source = binding["source"]
        if source not in VERIFICATION_MANIFEST_SOURCES:
            raise ValueError(f"binding {index} unsupported source: {source!r}")
        if source in seen_sources:
            raise ValueError(f"duplicate binding source: {source}")
        seen_sources.add(source)
        binding_file = binding["binding_file"]
        if (
            not isinstance(binding_file, str)
            or not binding_file.strip()
            or "\n" in binding_file
            or "\r" in binding_file
            or len(binding_file) > 1024
        ):
            raise ValueError(f"binding {index} binding_file malformed")
        bound_records = binding["records"]
        if not _is_int(bound_records) or bound_records < 0:
            raise ValueError(f"binding {index} records must be a non-negative integer")
        bound_head = binding["head_hash"]
        if not _is_hex64(bound_head):
            raise ValueError(
                f"binding {index} head_hash must be 64 lowercase hex characters"
            )
        if bound_records == 0 and bound_head != GENESIS_HASH:
            raise ValueError(f"binding {index} head_hash must be genesis hash for zero records")
        if bound_records > 0 and bound_head == GENESIS_HASH:
            raise ValueError(
                f"binding {index} head_hash cannot be genesis hash for non-zero records"
            )
        if bound_records > records:
            raise ValueError(
                f"binding {index} records {bound_records} exceeds manifest records {records}"
            )
    if version == VERIFICATION_MANIFEST_PREFLIGHT_VERSION:
        _validate_manifest_preflight_block(
            doc["preflight_record"], max_records=records
        )
    digest = doc["manifest_sha256"]
    if not _is_hex64(digest):
        raise ValueError("manifest_sha256 must be 64 lowercase hex characters")
    computed = _verification_manifest_digest(doc)
    if digest != computed:
        raise ValueError(
            f"manifest_sha256 mismatch: expected {computed}, got {digest}"
        )
    return doc


def build_verification_manifest(
    *,
    bindings: list[dict[str, Any]],
    records: int,
    chain_head_hash: str,
    preflight_record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """构造带完整性摘要的联合验证清单（不替代 witness/锚点签名）。"""
    doc: dict[str, Any] = {
        "manifest_version": (
            VERIFICATION_MANIFEST_PREFLIGHT_VERSION
            if preflight_record is not None
            else VERIFICATION_MANIFEST_VERSION
        ),
        "manifest_type": VERIFICATION_MANIFEST_TYPE,
        "chain_version": CHAIN_VERSION,
        "genesis_hash": GENESIS_HASH,
        "records": records,
        "chain_head_hash": chain_head_hash,
        "bindings": [dict(binding) for binding in bindings],
    }
    if preflight_record is not None:
        doc["preflight_record"] = copy.deepcopy(preflight_record)
    doc["manifest_sha256"] = _verification_manifest_digest(doc)
    return validate_verification_manifest(doc)


def load_verification_manifest(path: str | Path) -> dict[str, Any]:
    """读取并严格校验联合验证清单文件。"""
    manifest_path = Path(path).expanduser()
    try:
        raw = manifest_path.read_text(encoding="utf-8")
    except OSError as exc:
        raise ValueError(f"failed to read verification manifest: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(
            f"invalid JSON in verification manifest: {exc.msg}"
        ) from exc
    return validate_verification_manifest(doc)


def _verify_preflight_summary_sources(
    log_path: str | Path,
    summary: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str], bool]:
    """按预检摘要 sources 逐条校验日志前缀绑定。"""
    results: list[dict[str, Any]] = []
    errors: list[str] = []
    all_valid = True
    for source in summary["sources"]:
        sub_report = verify_signer_audit_log(
            log_path,
            allow_empty=True,
            bound_records=source["records"],
            bound_head_hash=source["head_hash"],
        )
        prefix_valid = sub_report.get("bound_prefix_valid") is True
        all_valid = all_valid and prefix_valid
        results.append(
            {
                "source": source["source"],
                "path": source["path"],
                "records": source["records"],
                "head_hash": source["head_hash"],
                "prefix_valid": prefix_valid,
            }
        )
        if not prefix_valid:
            tagged_any = False
            for error in sub_report["errors"]:
                if not error.startswith("bound prefix"):
                    continue
                tagged = (
                    "verification manifest preflight source "
                    f"{source['source']} [{source['path']}]: {error}"
                )
                if tagged not in errors:
                    errors.append(tagged)
                tagged_any = True
            if not tagged_any:
                tagged = (
                    "verification manifest preflight source "
                    f"{source['source']} [{source['path']}]: "
                    "bound prefix validation failed"
                )
                if tagged not in errors:
                    errors.append(tagged)
    return results, errors, all_valid


def verify_signer_audit_log_with_manifest(
    log_path: str | Path,
    manifest: dict[str, Any],
    *,
    manifest_file: str | Path | None = None,
    preflight_record_file: str | Path | None = None,
    allow_empty: bool = False,
) -> dict[str, Any]:
    """按联合验证清单一次校验全部绑定前缀与最终日志条数/链头。"""
    validate_verification_manifest(manifest)
    supplied_preflight_record: dict[str, Any] | None = None
    if preflight_record_file is not None:
        supplied_preflight_record = load_preflight_record(
            preflight_record_file
        )
    effective_allow_empty = bool(allow_empty or manifest["records"] == 0)
    report = verify_signer_audit_log(
        log_path,
        expect_head=manifest["chain_head_hash"],
        expect_records=manifest["records"],
        allow_empty=effective_allow_empty,
    )
    report["verification_manifest_file"] = (
        str(Path(manifest_file).expanduser()) if manifest_file is not None else None
    )
    report["verification_manifest_integrity_valid"] = True
    report["verification_manifest_sha256"] = manifest["manifest_sha256"]
    binding_results: list[dict[str, Any]] = []
    all_bindings_valid = True
    for binding in manifest["bindings"]:
        sub_report = verify_signer_audit_log(
            log_path,
            allow_empty=True,
            bound_records=binding["records"],
            bound_head_hash=binding["head_hash"],
        )
        prefix_valid = sub_report.get("bound_prefix_valid") is True
        all_bindings_valid = all_bindings_valid and prefix_valid
        binding_results.append(
            {
                "source": binding["source"],
                "binding_file": binding["binding_file"],
                "records": binding["records"],
                "head_hash": binding["head_hash"],
                "prefix_valid": prefix_valid,
            }
        )
        if not prefix_valid:
            for error in sub_report["errors"]:
                if not error.startswith("bound prefix"):
                    continue
                tagged = (
                    f"verification manifest binding {binding['source']}: {error}"
                )
                if tagged not in report["errors"]:
                    report["errors"].append(tagged)
    report["verification_manifest_bindings"] = binding_results
    preflight_valid = True
    if manifest["manifest_version"] == VERIFICATION_MANIFEST_PREFLIGHT_VERSION:
        block = manifest["preflight_record"]
        report["verification_manifest_preflight_present"] = True
        report["verification_manifest_preflight_record_sha256"] = block[
            "record_sha256"
        ]
        report["verification_manifest_preflight_summary_sha256"] = block[
            "summary_sha256"
        ]
        file_valid = True
        if supplied_preflight_record is not None:
            report["verification_manifest_preflight_file"] = str(
                Path(preflight_record_file).expanduser()
            )
            supplied_digest = _preflight_record_digest(
                supplied_preflight_record
            )
            if supplied_digest != block["record_sha256"]:
                file_valid = False
                report["errors"].append(
                    "verification manifest preflight record: record_sha256 "
                    f"mismatch: expected {block['record_sha256']}, got {supplied_digest}"
                )
            if (
                supplied_preflight_record["summary_sha256"]
                != block["summary_sha256"]
                or supplied_preflight_record["summary"] != block["summary"]
            ):
                file_valid = False
                report["errors"].append(
                    "verification manifest preflight record: summary mismatch "
                    "against manifest preflight_record"
                )
        results, preflight_errors, sources_valid = (
            _verify_preflight_summary_sources(
                log_path, block["summary"]
            )
        )
        report["verification_manifest_preflight_sources"] = results
        for error in preflight_errors:
            if error not in report["errors"]:
                report["errors"].append(error)
        preflight_valid = bool(file_valid and sources_valid)
        report["verification_manifest_preflight_valid"] = preflight_valid
    else:
        report["verification_manifest_preflight_present"] = False
        if supplied_preflight_record is not None:
            preflight_valid = False
            report["verification_manifest_preflight_file"] = str(
                Path(preflight_record_file).expanduser()
            )
            report["verification_manifest_preflight_valid"] = False
            report["errors"].append(
                "verification manifest preflight record file supplied but "
                "manifest has no preflight_record"
            )
    report["valid"] = bool(
        report["valid"] and all_bindings_valid and preflight_valid
    )
    return report


def verify_signer_audit_log(
    log_path: str | Path,
    *,
    expect_head: str | None = None,
    expect_records: int | None = None,
    allow_empty: bool = False,
    bound_records: int | None = None,
    bound_head_hash: str | None = None,
    binding_file: str | Path | None = None,
) -> dict[str, Any]:
    """校验审计日志哈希链；返回可 JSON 序列化的报告（不包含记录正文）。"""
    if (bound_records is None) != (bound_head_hash is None):
        raise ValueError("bound prefix requires both records and head hash")
    if bound_records is not None:
        if not _is_int(bound_records) or bound_records < 0:
            raise ValueError("bound_records must be a non-negative integer")
        if not _is_hex64(bound_head_hash):
            raise ValueError("bound_head_hash must be 64 lowercase hex characters")
        if bound_records == 0 and bound_head_hash != GENESIS_HASH:
            raise ValueError("bound_head_hash must be genesis hash for zero records")
        if bound_records > 0 and bound_head_hash == GENESIS_HASH:
            raise ValueError("bound_head_hash cannot be genesis hash for non-zero records")
    path = Path(log_path).expanduser()
    result: dict[str, Any] = {
        "valid": False,
        "audit_version": AUDIT_VERSION,
        "chain_version": CHAIN_VERSION,
        "records": 0,
        "chain_head_hash": GENESIS_HASH,
        "genesis_hash": GENESIS_HASH,
        "expected_head": expect_head,
        "expected_records": expect_records,
        "allow_empty": bool(allow_empty),
        "binding_file": (
            str(Path(binding_file).expanduser()) if binding_file is not None else None
        ),
        "bound_records": bound_records,
        "bound_head_hash": bound_head_hash,
        "bound_prefix_valid": None,
        "verification_manifest_file": None,
        "verification_manifest_integrity_valid": None,
        "verification_manifest_sha256": None,
        "verification_manifest_bindings": None,
        "verification_manifest_written": None,
        "verification_manifest_preflight_present": None,
        "verification_manifest_preflight_valid": None,
        "verification_manifest_preflight_file": None,
        "verification_manifest_preflight_record_sha256": None,
        "verification_manifest_preflight_summary_sha256": None,
        "verification_manifest_preflight_sources": None,
        "verification_manifest_preflight_record_written": None,
        "errors": [],
        "path": str(path),
    }
    errors: list[str] = result["errors"]
    try:
        raw = path.read_bytes()
    except OSError as exc:
        errors.append(f"failed to read audit log: {exc}")
        return result
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"invalid UTF-8 in audit log: {exc}")
        return result
    if text == "":
        if not allow_empty:
            errors.append("audit log is empty")
            return result
    else:
        if not text.endswith("\n"):
            errors.append("truncated final line: missing trailing newline")
        lines = text.splitlines()
        expected_prev = GENESIS_HASH
        head = GENESIS_HASH
        processed = 0
        prefix_hash = GENESIS_HASH if bound_records == 0 else None
        for index, line in enumerate(lines, 1):
            if not line.strip():
                errors.append(f"line {index}: blank line")
                break
            try:
                record = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"line {index}: invalid JSON: {exc.msg}")
                break
            try:
                record_hash = _validate_record(record, index)
            except ValueError as exc:
                errors.append(str(exc))
                break
            prev_hash = record["prev_hash"]
            if prev_hash != expected_prev:
                errors.append(
                    f"line {index}: prev_hash mismatch: expected {expected_prev}, "
                    f"got {prev_hash}"
                )
                break
            expected_prev = record_hash
            head = record_hash
            processed = index
            if bound_records is not None and index == bound_records:
                prefix_hash = record_hash
        result["records"] = processed
        result["chain_head_hash"] = head
        if bound_records is not None and not errors:
            if processed < bound_records:
                errors.append(
                    f"bound prefix incomplete: log has {processed} records, "
                    f"witness bound {bound_records}"
                )
                result["bound_prefix_valid"] = False
            elif prefix_hash != bound_head_hash:
                errors.append(
                    f"bound prefix head mismatch at record {bound_records}: "
                    f"expected {bound_head_hash}, got {prefix_hash}"
                )
                result["bound_prefix_valid"] = False
            else:
                result["bound_prefix_valid"] = True
    if bound_records is not None and not errors and text == "":
        if bound_records == 0:
            result["bound_prefix_valid"] = True
        else:
            errors.append(
                f"bound prefix incomplete: log has 0 records, "
                f"witness bound {bound_records}"
            )
            result["bound_prefix_valid"] = False
    if errors:
        result["valid"] = False
        if bound_records is not None and result["bound_prefix_valid"] is None:
            result["bound_prefix_valid"] = False
        return result
    if expect_records is not None and result["records"] != expect_records:
        errors.append(
            f"record count mismatch: expected {expect_records}, "
            f"got {result['records']}"
        )
    if expect_head is not None and result["chain_head_hash"] != expect_head:
        errors.append(
            f"chain head mismatch: expected {expect_head}, "
            f"got {result['chain_head_hash']}"
        )
    result["valid"] = not errors
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="离线校验 FramePilot 外部签名器调用审计日志哈希链"
    )
    parser.add_argument(
        "--audit-log", required=True, help="外部签名器调用审计 JSONL 日志路径"
    )
    parser.add_argument(
        "--expect-head",
        default="",
        help="可选：期望的最终 chain_head_hash（64 位小写 hex），用于固定已验证摘要",
    )
    parser.add_argument(
        "--expect-records",
        type=int,
        default=None,
        help="可选：期望的记录条数",
    )
    parser.add_argument(
        "--binding-file",
        default="",
        help=(
            "可选：已签名 witness.json 或外部锚点 JSON，读取其中 "
            "signer_call_audit_* 前缀绑定并校验日志前缀"
        ),
    )
    parser.add_argument(
        "--expect-prefix-records",
        type=int,
        default=None,
        help="可选：期望的签名绑定前缀记录数（须与 --expect-prefix-head 同时提供）",
    )
    parser.add_argument(
        "--expect-prefix-head",
        default="",
        help="可选：期望的签名绑定前缀链头（64 位小写 hex）",
    )
    parser.add_argument(
        "--anchor-binding-file",
        default="",
        help=(
            "可选：与 --write-manifest 搭配使用的已签名外部锚点 JSON，"
            "把 witness 与锚点两处审计前缀绑定写入同一份联合验证清单"
        ),
    )
    parser.add_argument(
        "--write-manifest",
        default="",
        help=(
            "可选：当 witness/锚点绑定与最终日志尾部全部校验通过后，"
            "写出联合验证清单 JSON 路径（失败时不写出）"
        ),
    )
    parser.add_argument(
        "--manifest-file",
        default="",
        help=(
            "可选：联合验证清单 JSON，一条命令同时校验其中全部绑定前缀"
            "与最终日志条数/链头（与 --binding-file/--expect-* 互斥）"
        ),
    )
    parser.add_argument(
        "--preflight-record",
        default="",
        help=(
            "可选：采集器启动期绑定预检记录 JSON；与 --write-manifest 搭配写入清单 v2，"
            "与 --manifest-file 搭配额外比对独立记录文件摘要（不传仍按清单内摘要校验）"
        ),
    )
    parser.add_argument(
        "--external-anchor-receipt",
        default="",
        help=(
            "可选：外部透明日志时间戳回执 JSON；与 --manifest-file 搭配校验回执绑定"
            "的 manifest_sha256、检查点签名与 Merkle 包含证明"
        ),
    )
    parser.add_argument(
        "--external-anchor-public-key",
        default="",
        help="可选：钉扎的外部透明日志 Ed25519 公钥 PEM 路径（提供回执时必填）",
    )
    parser.add_argument(
        "--external-anchor-url",
        default="",
        help=(
            "可选：外部透明日志服务基地址；提供时在线查询当前包含证明，"
            "检测日志回滚或条目缺失"
        ),
    )
    parser.add_argument(
        "--external-anchor-require-current",
        action="store_true",
        help=(
            "可选：要求外部回执 tree_size 等于在线日志当前树大小，"
            "用于发现本地证据整体回滚到旧快照（须配合 --external-anchor-url）"
        ),
    )
    parser.add_argument(
        "--external-anchor-state",
        default="",
        help="可选：外部锚定单调状态 JSON，要求其与回执完全一致",
    )
    parser.add_argument(
        "--external-anchor-expect-log-id",
        default="",
        help="可选：期望的外部透明日志 log_id",
    )
    parser.add_argument(
        "--monitor-attestation",
        default="",
        help=(
            "可选：透明日志多镜像监控器签名的监控证明 JSON；须配合 "
            "--monitor-public-key，且需要 --manifest-file"
        ),
    )
    parser.add_argument(
        "--monitor-public-key",
        default="",
        help="可选：钉扎的监控证明 Ed25519 公钥 PEM 路径（提供监控证明时必填）",
    )
    parser.add_argument(
        "--monitor-report",
        default="",
        help="可选：原始监控报告 JSON；提供时校验其摘要等于监控证明 report_sha256",
    )
    parser.add_argument(
        "--monitor-expect-log-id",
        default="",
        help="可选：期望的监控证明 log_id",
    )
    parser.add_argument(
        "--monitor-expect-sequence",
        type=int,
        default=None,
        help="可选：期望的监控证明序号（须为 v2 链式证明）",
    )
    parser.add_argument(
        "--monitor-previous-attestation",
        default="",
        help="可选：上一份监控证明 JSON，校验监控证明链摘要与序号连续性",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="允许空日志（默认空日志判为无效）",
    )
    parser.add_argument(
        "--out", default="", help="可选：把 JSON 校验报告同时写入该路径"
    )
    args = parser.parse_args(argv)
    manifest_path = args.manifest_file.strip()
    write_manifest_path = args.write_manifest.strip()
    anchor_binding_path = args.anchor_binding_file.strip()
    binding_path = args.binding_file.strip()
    preflight_record_path = args.preflight_record.strip()
    external_anchor_receipt_path = args.external_anchor_receipt.strip()
    external_anchor_public_key_path = args.external_anchor_public_key.strip()
    external_anchor_url = args.external_anchor_url.strip()
    external_anchor_state_path = args.external_anchor_state.strip()
    external_anchor_expect_log_id = args.external_anchor_expect_log_id.strip()
    external_anchor_require_current = bool(args.external_anchor_require_current)
    monitor_attestation_path = args.monitor_attestation.strip()
    monitor_public_key_path = args.monitor_public_key.strip()
    monitor_report_path = args.monitor_report.strip()
    monitor_expect_log_id = args.monitor_expect_log_id.strip()
    monitor_expect_sequence = args.monitor_expect_sequence
    monitor_previous_attestation_path = args.monitor_previous_attestation.strip()
    external_anchor_any = bool(
        external_anchor_receipt_path
        or external_anchor_public_key_path
        or external_anchor_url
        or external_anchor_state_path
        or external_anchor_expect_log_id
        or external_anchor_require_current
    )
    if external_anchor_any and not manifest_path:
        parser.error("--external-anchor-* options require --manifest-file")
    if external_anchor_any and not external_anchor_receipt_path:
        parser.error("--external-anchor-* options require --external-anchor-receipt")
    if external_anchor_receipt_path and not external_anchor_public_key_path:
        parser.error(
            "--external-anchor-receipt requires --external-anchor-public-key"
        )
    if external_anchor_require_current and not external_anchor_url:
        parser.error(
            "--external-anchor-require-current requires --external-anchor-url"
        )
    if external_anchor_public_key_path and not external_anchor_receipt_path:
        parser.error(
            "--external-anchor-public-key requires --external-anchor-receipt"
        )
    monitor_any = bool(
        monitor_attestation_path
        or monitor_public_key_path
        or monitor_report_path
        or monitor_expect_log_id
        or monitor_expect_sequence is not None
        or monitor_previous_attestation_path
    )
    if monitor_any and not manifest_path:
        parser.error("--monitor-* options require --manifest-file")
    if monitor_attestation_path and not monitor_public_key_path:
        parser.error("--monitor-attestation requires --monitor-public-key")
    if (
        monitor_public_key_path
        or monitor_report_path
        or monitor_expect_log_id
        or monitor_expect_sequence is not None
        or monitor_previous_attestation_path
    ) and not monitor_attestation_path:
        parser.error(
            "--monitor-public-key/--monitor-report/--monitor-expect-log-id/"
            "--monitor-expect-sequence/--monitor-previous-attestation require --monitor-attestation"
        )
    if manifest_path:
        if (
            binding_path
            or anchor_binding_path
            or write_manifest_path
            or args.expect_head
            or args.expect_records is not None
            or args.expect_prefix_records is not None
            or args.expect_prefix_head
        ):
            parser.error(
                "--manifest-file cannot be combined with binding, prefix, expectation "
                "or --write-manifest options"
            )
        try:
            manifest = load_verification_manifest(manifest_path)
        except ValueError as exc:
            print(f"invalid verification manifest: {exc}", file=sys.stderr)
            return 2
        if preflight_record_path:
            try:
                load_preflight_record(preflight_record_path)
            except ValueError as exc:
                print(f"invalid preflight record: {exc}", file=sys.stderr)
                return 2
        external_anchor_mod = None
        external_anchor_receipt_doc = None
        if external_anchor_receipt_path:
            try:
                external_anchor_mod = _load_external_anchor_module()
                external_anchor_mod.load_log_public_key(
                    external_anchor_public_key_path
                )
                external_anchor_receipt_doc = external_anchor_mod.load_receipt(
                    external_anchor_receipt_path
                )
            except ValueError as exc:
                print(f"invalid external anchor receipt: {exc}", file=sys.stderr)
                return 2
        monitor_mod = None
        monitor_attestation_doc = None
        monitor_report_doc = None
        monitor_previous_attestation_doc = None
        if monitor_attestation_path:
            try:
                monitor_mod = _load_monitor_module()
                monitor_attestation_doc = monitor_mod.load_monitor_attestation(
                    monitor_attestation_path
                )
                monitor_mod.anchor.load_log_public_key(monitor_public_key_path)
                if monitor_report_path:
                    try:
                        raw_report = Path(monitor_report_path).expanduser().read_text(
                            encoding="utf-8"
                        )
                    except OSError as exc:
                        raise ValueError(f"failed to read monitor report: {exc}") from exc
                    try:
                        monitor_report_doc = json.loads(raw_report)
                    except json.JSONDecodeError as exc:
                        raise ValueError(
                            f"invalid JSON in monitor report: {exc.msg}"
                        ) from exc
                    if not isinstance(monitor_report_doc, dict):
                        raise ValueError("monitor report must be a JSON object")
                if monitor_previous_attestation_path:
                    monitor_previous_attestation_doc = (
                        monitor_mod.load_monitor_attestation(
                            monitor_previous_attestation_path
                        )
                    )
                    if "attestation_sequence" not in monitor_previous_attestation_doc:
                        raise ValueError(
                            "previous monitor attestation chain fields unavailable (version 1)"
                        )
            except (ValueError, OSError) as exc:
                print(f"invalid monitor attestation: {exc}", file=sys.stderr)
                return 2
        report = verify_signer_audit_log_with_manifest(
            args.audit_log,
            manifest,
            manifest_file=manifest_path,
            preflight_record_file=preflight_record_path or None,
            allow_empty=args.allow_empty,
        )
        if external_anchor_receipt_doc is not None:
            assert external_anchor_mod is not None
            receipt_doc = external_anchor_receipt_doc
            report["external_anchor_present"] = True
            report["external_anchor_receipt_sha256"] = receipt_doc["receipt_sha256"]
            report["external_anchor_log_id"] = receipt_doc["log_id"]
            report["external_anchor_key_id"] = receipt_doc["checkpoint"]["key_id"]
            report["external_anchor_index"] = receipt_doc["log_index"]
            report["external_anchor_tree_size"] = receipt_doc["tree_size"]
            report["external_anchor_statement_type"] = receipt_doc["statement_type"]
            report["external_anchor_statement_sha256"] = receipt_doc["statement_sha256"]
            report["external_anchor_logged_at"] = receipt_doc["logged_at"]
            report["external_anchor_leaf_hash"] = receipt_doc["leaf_hash"]
            try:
                anchor_report = external_anchor_mod.verify_receipt_document(
                    receipt_doc,
                    expected_statement_sha256=manifest["manifest_sha256"],
                    public_key_path=external_anchor_public_key_path,
                    expected_log_id=external_anchor_expect_log_id or None,
                    online_url=external_anchor_url or None,
                    require_current=external_anchor_require_current,
                    state_path=external_anchor_state_path or None,
                    token=os.environ.get("FRAMEPILOT_EXTERNAL_ANCHOR_TOKEN", ""),
                )
            except (
                ValueError,
                external_anchor_mod.ExternalAnchorError,
            ) as exc:
                error_text = f"external anchor: {exc}"
                report["external_anchor_valid"] = False
                report["external_anchor_checkpoint_signature_valid"] = False
                report["external_anchor_inclusion_proof_valid"] = False
                report["external_anchor_online_checked"] = False
                report["external_anchor_current_matches"] = None
                report["external_anchor_require_current"] = external_anchor_require_current
                report["external_anchor_state_checked"] = False
                report["external_anchor_state_matches"] = None
                report["external_anchor_errors"] = [error_text]
                report["errors"].append(error_text)
                report["valid"] = False
            else:
                report["external_anchor_valid"] = anchor_report["valid"]
                report["external_anchor_checkpoint_signature_valid"] = anchor_report[
                    "checkpoint_signature_valid"
                ]
                report["external_anchor_inclusion_proof_valid"] = anchor_report[
                    "inclusion_proof_valid"
                ]
                report["external_anchor_statement_matches"] = anchor_report[
                    "statement_matches"
                ]
                report["external_anchor_checkpoint_root_hash"] = anchor_report[
                    "checkpoint_root_hash"
                ]
                report["external_anchor_checkpoint_issued_at"] = anchor_report[
                    "checkpoint_issued_at"
                ]
                report["external_anchor_online_checked"] = anchor_report["online_checked"]
                report["external_anchor_url"] = anchor_report["online_url"]
                report["external_anchor_current_tree_size"] = anchor_report[
                    "current_tree_size"
                ]
                report["external_anchor_current_root_hash"] = anchor_report[
                    "current_root_hash"
                ]
                report["external_anchor_current_matches"] = anchor_report[
                    "current_matches"
                ]
                report["external_anchor_require_current"] = anchor_report[
                    "require_current"
                ]
                report["external_anchor_state_checked"] = anchor_report["state_checked"]
                report["external_anchor_state_matches"] = anchor_report["state_matches"]
                report["external_anchor_errors"] = list(anchor_report["errors"])
                if not anchor_report["valid"]:
                    report["valid"] = False
                    for error in anchor_report["errors"]:
                        report["errors"].append(f"external anchor: {error}")
        if monitor_attestation_doc is not None:
            assert monitor_mod is not None
            att_doc = monitor_attestation_doc
            report["monitor_attestation_present"] = True
            report["monitor_attestation_file"] = str(
                Path(monitor_attestation_path).expanduser()
            )
            report["monitor_attestation_key_id"] = att_doc["attestation_key_id"]
            report["monitor_attestation_report_sha256"] = att_doc["report_sha256"]
            report["monitor_attestation_log_id"] = att_doc["log_id"]
            report["monitor_attestation_checkpoint_key_id"] = att_doc[
                "checkpoint_key_id"
            ]
            report["monitor_attestation_highest_tree_size"] = att_doc[
                "highest_tree_size"
            ]
            report["monitor_attestation_highest_root_hash"] = att_doc[
                "highest_root_hash"
            ]
            report["monitor_attestation_sequence"] = att_doc.get(
                "attestation_sequence"
            )
            report["monitor_attestation_previous_sha256"] = att_doc.get(
                "previous_attestation_sha256"
            )
            try:
                attest_pub, attest_pub_id = monitor_mod.anchor.load_log_public_key(
                    monitor_public_key_path
                )
                att_check = monitor_mod.verify_monitor_attestation(
                    att_doc,
                    attest_pub,
                    attest_pub_id,
                    report_doc=monitor_report_doc,
                    expected_sequence=monitor_expect_sequence,
                    previous_attestation_doc=monitor_previous_attestation_doc,
                )
            except ValueError as exc:
                print(f"invalid monitor attestation: {exc}", file=sys.stderr)
                return 2
            monitor_errors = list(att_check["errors"])
            expected_log_id = monitor_expect_log_id or (
                external_anchor_receipt_doc["log_id"]
                if external_anchor_receipt_doc is not None
                else ""
            )
            if expected_log_id and att_doc["log_id"] != expected_log_id:
                monitor_errors.append(
                    f"log_id mismatch: expected {expected_log_id}, got {att_doc['log_id']}"
                )
            matches_anchor: bool | None = None
            if external_anchor_receipt_doc is not None:
                receipt_doc = external_anchor_receipt_doc
                matches_anchor = bool(
                    att_doc["log_id"] == receipt_doc["log_id"]
                    and att_doc["checkpoint_key_id"]
                    == receipt_doc["checkpoint"]["key_id"]
                    and att_doc["highest_tree_size"] == receipt_doc["tree_size"]
                    and att_doc["highest_root_hash"]
                    == receipt_doc["checkpoint"]["root_hash"]
                )
                if (
                    att_doc["checkpoint_key_id"]
                    != receipt_doc["checkpoint"]["key_id"]
                ):
                    monitor_errors.append(
                        "checkpoint_key_id mismatch with external anchor receipt: "
                        f"expected {receipt_doc['checkpoint']['key_id']}, "
                        f"got {att_doc['checkpoint_key_id']}"
                    )
                if att_doc["highest_tree_size"] != receipt_doc["tree_size"]:
                    monitor_errors.append(
                        f"highest_tree_size {att_doc['highest_tree_size']} does not "
                        f"match external anchor receipt tree_size {receipt_doc['tree_size']}"
                    )
                if (
                    att_doc["highest_root_hash"]
                    != receipt_doc["checkpoint"]["root_hash"]
                ):
                    monitor_errors.append(
                        "highest_root_hash does not match external anchor receipt "
                        "checkpoint root_hash"
                    )
            monitor_valid = bool(
                att_check["valid"]
                and not monitor_errors
                and matches_anchor is not False
            )
            report["monitor_attestation_valid"] = monitor_valid
            report["monitor_attestation_signature_valid"] = att_check[
                "signature_valid"
            ]
            report["monitor_attestation_key_id_matches"] = att_check[
                "key_id_matches"
            ]
            report["monitor_attestation_report_sha_matches"] = att_check[
                "report_sha_matches"
            ]
            report["monitor_attestation_claims_valid"] = att_check["claims_valid"]
            report["monitor_attestation_previous_sha_matches"] = att_check[
                "previous_attestation_sha_matches"
            ]
            report["monitor_attestation_previous_signature_valid"] = att_check[
                "previous_signature_valid"
            ]
            report["monitor_attestation_chain_valid"] = att_check["chain_valid"]
            report["monitor_attestation_matches_anchor"] = matches_anchor
            report["monitor_attestation_errors"] = monitor_errors
            if not monitor_valid:
                report["valid"] = False
                for error in monitor_errors:
                    report["errors"].append(f"monitor attestation: {error}")
        rendered = json.dumps(report, ensure_ascii=False, indent=2)
        print(rendered)
        if args.out:
            try:
                Path(args.out).write_text(rendered + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"failed to write report: {exc}", file=sys.stderr)
                return 2
        return 0 if report["valid"] else 1
    if anchor_binding_path and not write_manifest_path:
        parser.error("--anchor-binding-file requires --write-manifest")
    if preflight_record_path and not write_manifest_path:
        parser.error("--preflight-record requires --write-manifest")
    if write_manifest_path and not binding_path:
        parser.error("--write-manifest requires --binding-file")
    preflight_block: dict[str, Any] | None = None
    if preflight_record_path:
        try:
            preflight_doc = load_preflight_record(preflight_record_path)
            preflight_block = build_preflight_manifest_record(
                preflight_doc, preflight_record_path
            )
        except ValueError as exc:
            print(f"invalid preflight record: {exc}", file=sys.stderr)
            return 2
    expect_head: str | None = None
    if args.expect_head:
        expect_head = args.expect_head.strip()
        if not HEX64_RE.fullmatch(expect_head):
            parser.error("--expect-head must be 64 lowercase hex characters")
    if args.expect_records is not None and args.expect_records < 0:
        parser.error("--expect-records must be a non-negative integer")
    bound_records: int | None = None
    bound_head: str | None = None
    if (args.expect_prefix_records is None) != (not args.expect_prefix_head):
        parser.error(
            "--expect-prefix-records and --expect-prefix-head must be provided together"
        )
    if args.expect_prefix_records is not None:
        if args.expect_prefix_records < 0:
            parser.error("--expect-prefix-records must be a non-negative integer")
        bound_records = args.expect_prefix_records
        bound_head = args.expect_prefix_head.strip()
        if not HEX64_RE.fullmatch(bound_head):
            parser.error(
                "--expect-prefix-head must be 64 lowercase hex characters"
            )
        if bound_records == 0 and bound_head != GENESIS_HASH:
            parser.error("--expect-prefix-head must be genesis hash for zero records")
        if bound_records > 0 and bound_head == GENESIS_HASH:
            parser.error(
                "--expect-prefix-head cannot be genesis hash for non-zero records"
            )
    if binding_path:
        try:
            file_records, file_head = load_signing_binding(binding_path)
        except ValueError as exc:
            print(f"invalid binding file: {exc}", file=sys.stderr)
            return 2
        if bound_records is not None and (
            bound_records != file_records or bound_head != file_head
        ):
            parser.error(
                "--binding-file conflicts with --expect-prefix-records/--expect-prefix-head"
            )
        bound_records, bound_head = file_records, file_head
    anchor_file_records: int | None = None
    anchor_file_head: str | None = None
    if anchor_binding_path:
        try:
            anchor_file_records, anchor_file_head = load_signing_binding(
                anchor_binding_path
            )
        except ValueError as exc:
            print(f"invalid anchor binding file: {exc}", file=sys.stderr)
            return 2
    report = verify_signer_audit_log(
        args.audit_log,
        expect_head=expect_head,
        expect_records=args.expect_records,
        allow_empty=args.allow_empty,
        bound_records=bound_records,
        bound_head_hash=bound_head,
        binding_file=binding_path or None,
    )
    if (
        anchor_binding_path
        and anchor_file_records is not None
        and anchor_file_head is not None
    ):
        anchor_report = verify_signer_audit_log(
            args.audit_log,
            allow_empty=args.allow_empty,
            bound_records=anchor_file_records,
            bound_head_hash=anchor_file_head,
        )
        if (
            anchor_report["valid"] is not True
            or anchor_report["bound_prefix_valid"] is not True
        ):
            report["valid"] = False
            for error in anchor_report["errors"]:
                if error.startswith("bound prefix"):
                    tagged = "anchor binding: " + error
                    if tagged not in report["errors"]:
                        report["errors"].append(tagged)
                elif error not in report["errors"]:
                    report["errors"].append(error)
    if preflight_block is not None:
        report["verification_manifest_preflight_present"] = True
        report["verification_manifest_preflight_record_sha256"] = (
            preflight_block["record_sha256"]
        )
        report["verification_manifest_preflight_summary_sha256"] = (
            preflight_block["summary_sha256"]
        )
        preflight_sources, preflight_errors, preflight_sources_valid = (
            _verify_preflight_summary_sources(
                args.audit_log, preflight_block["summary"]
            )
        )
        report["verification_manifest_preflight_sources"] = preflight_sources
        report["verification_manifest_preflight_valid"] = (
            preflight_sources_valid
        )
        for error in preflight_errors:
            if error not in report["errors"]:
                report["errors"].append(error)
        if not preflight_sources_valid:
            report["valid"] = False
    if write_manifest_path and report["valid"]:
        manifest_bindings = [
            {
                "binding_version": VERIFICATION_MANIFEST_BINDING_VERSION,
                "source": "witness",
                "binding_file": binding_path,
                "records": file_records,
                "head_hash": file_head,
            }
        ]
        if anchor_binding_path:
            manifest_bindings.append(
                {
                    "binding_version": VERIFICATION_MANIFEST_BINDING_VERSION,
                    "source": "witness_anchor",
                    "binding_file": anchor_binding_path,
                    "records": anchor_file_records,
                    "head_hash": anchor_file_head,
                }
            )
        try:
            manifest_doc = build_verification_manifest(
                bindings=manifest_bindings,
                records=report["records"],
                chain_head_hash=report["chain_head_hash"],
                preflight_record=preflight_block,
            )
            manifest_target = Path(write_manifest_path).expanduser()
            manifest_target.write_text(
                json.dumps(manifest_doc, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8",
            )
        except (ValueError, OSError) as exc:
            print(f"failed to write verification manifest: {exc}", file=sys.stderr)
            return 2
        report["verification_manifest_written"] = str(manifest_target)
        report["verification_manifest_sha256"] = manifest_doc["manifest_sha256"]
        if preflight_block is not None:
            report["verification_manifest_preflight_record_written"] = str(
                manifest_target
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
    raise SystemExit(main())