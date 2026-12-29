#!/usr/bin/env python3
"""v0.5.36 外部审计链头检查点采集器与多副本防回滚归档。

用途：定期从 FramePilot 拉取 GET /api/v1/audit/checkpoint，先按外部信任配置验签
（Ed25519 公钥/吊销列表或 HMAC；默认拒绝 unsigned），再写入外部存储上的只追加归档：

    <out-dir>/index.jsonl                归档索引（逐条哈希链，检测删改与乱序）
    <out-dir>/checkpoint_00000001.json   不可变检查点快照（服务端签名原文）
    <out-dir>/latest.json                最新检查点原文，可直接传给 verify_audit_bundle.py --checkpoint

支持通过可重复的 --mirror-dir 写入多个独立副本：所有副本必须共享同一历史前缀，
跨副本分叉会被拒绝；某个副本缺失或落后时，采集器会先拒绝回滚/分叉，再从领先副本
原子追赶修复。默认单目录行为保持兼容。

v0.5.20 新增见证历史链分段归档：通过 --witness-history-max-records 控制每段记录的
最大条数，超过阈值时将较早的已签名历史记录封存到 witness_history_segments/ 下的
不可变段文件，并以 witness_history_manifest.json 记录段清单/哈希与边界；活动历史
继续保存在 witness_history.jsonl。离线 verify-only 会顺序验证段文件哈希、规范化
字节、见证哈希链、逐条签名、归档行绑定、外部锚点和跨副本段布局一致性。

v0.5.21 为 witness_history_manifest.json 增加独立的 Ed25519 侧车签名
（witness_history_manifest.sig），签名覆盖 manifest 原始字节的 SHA-256，防止
清单字段被篡改或替换；verify-only 强制校验签名、吊销与跨副本一致性，旧版无签名
清单在下一次采集写入时自动补签，未补签前离线校验失败关闭。

v0.5.22 为外部回滚锚点 --witness-anchor 嵌入 Ed25519 签名（覆盖锚点除 signature
外的规范 JSON），防止锚点被与归档一起改写或回滚；verify-only 强制校验签名、信任
公钥与吊销状态，v0.5.21 无签名锚点在下一次带见证私钥采集时自动补签。

v0.5.23 将外部锚点缺失改为默认失败关闭：配置的 --witness-anchor 文件不存在时必须
显式传入 --witness-anchor-bootstrap 才能创建新锚点，已有锚点仍严格验签；同时校验
多个 --witness-anchor 的状态一致性，verify-only 报告 witness_anchor_count /
witness_anchor_consistent，跨锚点回滚或分叉报 witness anchors diverge。

v0.5.24 增加时间戳完整性保护：witness、历史记录、分段清单、清单侧车签名与外部锚点
时间戳必须是严格 UTC ISO-8601（Z 结尾）；见证历史 witnessed_at 必须单调不减；锚点
updated_at 必须等于对应历史记录 witnessed_at 且与签名 signed_at 一致；清单侧车签名
时间不得早于清单更新时间或最后封存记录；采集写入与锚点准备阶段拒绝时钟回滚。

v0.5.25 支持角色分离签名密钥：witness 记录、历史清单侧车、外部锚点可分别使用独立
Ed25519 签名私钥（--witness-manifest-signing-key / --witness-anchor-signing-key，也可由
AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH / AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH 提供），
并通过 --witness-manifest-public-key / --witness-anchor-public-key 指定角色独立信任公钥；
未提供角色独立密钥或信任列表时保持共享见证密钥兼容。角色信任列表显式配置后不跨角色
借用公钥；角色密钥同受吊销列表与写入前校验约束，验证报告按角色分别记录签名密钥 ID。

v0.5.26 增加严格角色分离密钥策略（--witness-role-separation-policy strict）：写入时
强制显式提供 witness / manifest / anchor 三角色独立私钥并拒绝复用同一 key_id；只读
校验时强制显式提供各角色信任公钥列表，并要求同一归档中 witness、清单侧车、外部锚点
实际签名密钥两两不同。默认 compat 策略保持 v0.5.25 行为；验证报告新增
witness_role_separation_policy / witness_role_separation_valid /
witness_role_separation_errors，明确区分“兼容可验证”与“严格角色分离合规”。

v0.5.27 支持进程外签名器（外部密钥托管边界）：新增 --witness-signer-command /
--witness-manifest-signer-command / --witness-anchor-signer-command（也可由
AUDIT_WITNESS_SIGNER_COMMAND / AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND /
AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND 提供），采集器进程不读取私钥文件，而是通过
stdin/stdout JSON 协议（protocol_version=1：describe 获取公钥、sign 对规范字节签名）
调用独立可执行程序或 KMS/HSM 适配器；每次签名响应都会用已固定公钥验签，拒绝协议
错误、公钥漂移或非法签名。同角色私钥文件与外部签名器命令互斥。新增
--witness-key-custody-policy {any,external}：external 要求写入路径所有活动签名角色
均使用外部签名器（不读取进程内私钥文件），否则在任何写入前失败关闭；采集摘要新增
witness_key_custody_policy 与各角色签名托管方式字段。

v0.5.28 增加签名器公钥钉扎（key pinning）：新增
--witness-signer-public-key / --witness-manifest-signer-public-key /
--witness-anchor-signer-public-key 指定各角色允许的 Ed25519 公钥（可重复以支持
轮换窗口），提供后该角色活动签名器公钥必须命中钉扎列表；新增
--witness-key-pin-policy {any,pinned}（默认 any），pinned 要求写入路径全部活动
签名角色均有钉扎公钥且匹配，否则退出码 2、不拉取不写入。钉扎同时适用于文件私钥
与外部签名器，防止签名器进程或适配器被替换后以新密钥继续签发；采集摘要新增
witness_key_pin_policy 与 witness_signer_key_pinned / manifest_signer_key_pinned /
anchor_signer_key_pinned；--verify-only 忽略钉扎策略，按信任公钥离线验签。

v0.5.29 增加版本化签名钉扎策略清单（pin bundle）：新增
--witness-signer-pin-file 指向 pinned-signers.json，新增可重复的
--witness-signer-pin-trust-public-key 指定清单签名者信任公钥。清单包含
bundle_version、policy_id、key_pin_policy、issued_at / not_before / expires_at、
三角色 pins 与 Ed25519 签名；采集器在拉取与写入前验证签名信任、清单指纹、
时间窗口与字段完整性，清单策略与显式 --witness-key-pin-policy 冲突时退出码 2；
清单钉扎与命令行显式钉扎合并生效。采集摘要新增 witness_pin_bundle 元数据
（policy_id、bundle_sha256、signer_key_id、有效期与各角色钉扎数量）。
--verify-only 不加载清单，按信任公钥离线验签。

v0.5.30 为签名钉扎清单增加单调序号防重放：清单新增非负整数 bundle_seq（v0.5.29
旧清单省略时按 0 兼容），新增 --witness-signer-pin-state 指向本地防重放状态文件
（默认 <out-dir>/signer_pin_state.json，也可由 AUDIT_WITNESS_SIGNER_PIN_STATE 提供）。
采集预检读取已接受状态：bundle_seq 低于已接受值报 replay detected，同序号但清单
bundle_sha256 不同报 sequence divergence，状态文件损坏/字段非法同样退出码 2 且
零写入；首次接受或更高序号成功采集后原子写入状态（unchanged 不重写）；采集摘要
新增 witness_pin_bundle.bundle_seq 与 witness_pin_bundle_state（状态、序号、指纹、
路径）。--verify-only 不读取清单与防重放状态。

v0.5.31 为钉扎清单防重放状态增加跨进程文件锁：新增
--witness-signer-pin-state-lock-timeout（默认 30 秒，可读取
AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT）控制等待锁的超时时间。采集器在全部
预检通过后、拉取前以独占方式锁定 <state>.lock，锁内二次读取并校验状态文件后再拉取
检查点与写入归档，成功采集推进状态后释放锁；锁文件保留作为协调侧车。状态在预检与
加锁之间被其他采集器推进时会以退出码 2 拒绝重放/分叉且不拉取不写归档；等待超时同样
退出码 2。采集摘要 witness_pin_bundle_state 新增 lock_path 与 lock_wait_ms。
--verify-only 不涉及清单、状态与文件锁。

v0.5.32 增加外部签名器调用审计与调用次数上限：新增
--witness-signer-audit-log（或 AUDIT_WITNESS_SIGNER_AUDIT_LOG）将每次 describe/sign
调用以 JSONL 追加写入指定日志（仅记录审计版本、UTC 时间、角色、操作、结果、退出码、
耗时毫秒、key_id 与可执行文件名，不记录 payload、签名或 stdout/stderr）；新增
--witness-signer-max-calls（或 AUDIT_WITNESS_SIGNER_MAX_CALLS，默认 0 不限制）限制单次
采集允许发起的签名器子进程调用总数，超限时在启动被拒子进程前退出码 2 且不拉取不
写归档，日志记录 outcome=denied_budget。全部 describe 完成后、拉取前还会按本次活动
外部角色与锚点数量核算最坏所需调用总数，剩余预算不足同样在拉取前退出码 2 零写入，
避免签名阶段中途超限。审计日志写入失败同样在拉取前退出码 2。
成功采集摘要新增顶层 witness_signer_audit（计数、max_calls、log_enabled/log_path、
records_written 与按角色统计）；未提供签名器命令时 --verify-only 不调用外部签名器、不写审计日志。

v0.5.33 将已接受的签名钉扎清单绑定进签名见证：当采集使用 --witness-signer-pin-file 且写入
witness 时，已签名 witness 记录新增 signer_pin_bundle_version / signer_pin_bundle_seq /
signer_pin_bundle_sha256 / signer_pin_bundle_policy_id / signer_pin_bundle_signer_key_id 字段，
随 witness 签名、见证历史链与外部锚点一起受保护；旧版无绑定字段的 witness 记录继续兼容。
采集在取得状态锁后、拉取前从 witness.json 与见证历史（活动文件及封存段）向前读取最近绑定
高水位：bundle_seq 低于高水位报 replay detected，同序号但指纹不同报 sequence divergence，
即使 signer_pin_state.json 被删除或回滚到旧版本也无法重放旧清单；成功摘要
witness_pin_bundle_state 新增 witness_binding_status 与 witness_bound_bundle_seq，witness
摘要新增 signer_pin_bundle_bound / seq / sha256 / policy_id。离线 verify-only 校验绑定字段
结构，并要求见证历史中绑定序号单调递增、同序号指纹不分叉。

v0.5.34 为外部签名器调用审计日志增加 SHA-256 哈希链：审计记录版本升至 2，每条记录新增
prev_hash（首条为 64 个 0）与 record_hash（覆盖除 record_hash 外全部字段的规范 JSON
哈希），每次追加前先校验已有日志的完整链，日志损坏或 legacy v1 记录会失败关闭退出码 2
且不调用签名器不拉取；追加成功后摘要新增 chain_version / chain_genesis_hash /
chain_head_hash / chain_length。新增独立脚本 scripts/verify_signer_audit_log.py 离线校验
日志链（可选 --expect-head / --expect-records 固定已发布摘要，--allow-empty 允许空日志），
可检出字段篡改、删行/换序、尾部截断、版本混用与摘要不匹配；--verify-only 不读取既有
调用审计日志，保持只读无副作用。

v0.5.35 将外部签名器调用审计日志的前缀链头绑定进签名 witness 与外部锚点：启用
--witness-signer-audit-log 时，witness 文档在签名前写入 signer_call_audit_chain_version /
signer_call_audit_prefix_records / signer_call_audit_prefix_head_hash（覆盖截至所有
describe 调用完成、witness 签名调用之前的审计链前缀）；外部锚点在同一轮 witness 与
manifest 签名调用完成后、锚点签名之前写入同一组字段，覆盖 witness/manifest sign 记录；
两组字段均进入 Ed25519 签名与 witness 历史哈希，旧版无字段记录继续兼容。verify-only
报告 witness_signer_call_audit_prefix。离线脚本 verify_signer_audit_log.py 新增
--binding-file（可直接读 witness.json 或锚点 JSON）以及 --expect-prefix-records /
--expect-prefix-head，校验日志指定条数处的前缀链头与签名绑定一致，检出整份日志被
替换为另一条自洽哈希链或被截断到绑定前缀之后。

v0.5.36 将整链替换检测前移到采集器启动期：在调用任何外部签名器（describe/sign）、
拉取检查点或写入归档之前，读取主归档/镜像 witness.json（或其最近带绑定的历史记录）
与全部既有 --witness-anchor 的签名前缀绑定，先校验绑定所在 witness/锚点签名与信任
公钥，再核对当前 --witness-signer-audit-log 对应条数的前缀链头。若日志被替换为另一条
自洽链、被截断、审核日志未启用或绑定结构/签名非法，采集器立即退出码 2 失败关闭，
不产生签名器调用记录、不拉取、不写归档与状态；成功摘要新增顶层
witness_signer_audit_binding_preflight（checked、bindings_checked、sources 与各来源
条数/链头）。--verify-only 仍不读取调用审计日志、不调用外部签名器。

v0.5.38 增强启动期绑定预检的多副本一致性：预检摘要新增顶层 candidates 与
consistency。candidates 逐项列出主归档、全部镜像归档与全部 --witness-anchor 的
角色、路径、状态（verified、legacy_unbound、missing_witness、missing_archive、
missing_anchor）、原因、绑定来源以及通过校验后的条数/链头；consistency 汇总
主归档/镜像/锚点的存在、已验证、旧版无绑定与缺失数量，以及 witness 副本一致性、
锚点副本一致性与跨来源绑定存在性一致性标志。只要已有任一来源带签名绑定，而其他
既有归档/锚点缺失绑定（或主归档存在但 witness.json 缺失），即以“presence mismatch”
失败关闭；主归档与镜像之间、多个锚点之间若绑定的条数或链头不同，则分别以
“witness archive audit binding divergence” / “witness anchor audit binding divergence”
失败关闭。旧版全部无绑定的归档与锚点继续兼容；缺失的新镜像目录或尚未创建的锚点
路径仅记入 candidates 并跳过，不触发存在性冲突。--verify-only 不执行预检，摘要中
candidates 为空、consistency 计数为零且标志为 true。

v0.5.39 在启动期绑定预检中增加跨种类 witness/anchor 状态一致性：consistency 新增
anchor_witness_state_checked 与 anchor_witness_state_consistent。对每个通过签名与
绑定校验的既有锚点，比对 witness_seq、witness_hash、archive_seq、entry_hash 与
updated_at/witnessed_at 是否与全部已验证主归档/镜像 witness 一致；任一字段不同
报 witness anchor state mismatch 并退出码 2，发生在任何签名器调用、拉取与写入
之前且零写入。覆盖单锚点回退旧版本但绑定前缀仍自洽、多锚点同时回退同一旧状态、
仅回拨锚点时间戳等混搭；合法场景允许锚点与 witness 绑定前缀条数不同但状态须一致；
旧版无绑定来源与仅 legacy 锚点继续跳过跨种类比对。不改文件格式与服务端接口。

v0.5.40 支持把启动期绑定预检摘要持久化为独立记录文件：新增
--witness-signer-audit-preflight-record（或 AUDIT_WITNESS_SIGNER_AUDIT_PREFLIGHT_RECORD）
在采集成功写入归档与钉扎状态后原子写出 record_version=1 的预检记录 JSON，
包含 record_type、summary 与 summary_sha256（summary 规范 JSON 的 SHA-256）；
预检失败时保持零写入，--verify-only 忽略该参数且不写记录。传入该参数时采集摘要
新增顶层 witness_signer_audit_binding_preflight_record 元数据；该记录可直接嵌入
verify_signer_audit_log.py 的联合验证清单 v2 并由单条离线命令复核预检来源前缀。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import hmac
import importlib.util
import json
import math
import os
import re
import secrets
import shlex
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

ARCHIVE_VERSION = 1
INDEX_NAME = "index.jsonl"
LATEST_NAME = "latest.json"
WITNESS_NAME = "witness.json"
WITNESS_HISTORY_NAME = "witness_history.jsonl"
WITNESS_HISTORY_MANIFEST_NAME = "witness_history_manifest.json"
WITNESS_HISTORY_MANIFEST_SIG_NAME = "witness_history_manifest.sig"
WITNESS_HISTORY_SEGMENTS_DIR = "witness_history_segments"
WITNESS_HISTORY_MANIFEST_VERSION = 1
WITNESS_HISTORY_MANIFEST_SIG_VERSION = 1
WITNESS_VERSION = 2
WITNESS_LEGACY_VERSION = 1
ANCHOR_VERSION = 1
ANCHOR_SIGNATURE_VERSION = 1
ROLE_SEPARATION_POLICIES = ("compat", "strict")
KEY_CUSTODY_POLICIES = ("any", "external")
KEY_PIN_POLICIES = ("any", "pinned")
SIGNER_PIN_BUNDLE_VERSION = 1
SIGNER_PIN_BUNDLE_ROLES = ("witness", "manifest", "anchor")
SIGNER_PIN_BUNDLE_FIELDS = frozenset(
    {
        "bundle_version",
        "bundle_seq",
        "policy_id",
        "key_pin_policy",
        "issued_at",
        "not_before",
        "expires_at",
        "pins",
        "approval",
        "signature",
    }
)
SIGNER_PIN_STATE_VERSION = 1
SIGNER_PIN_STATE_FILENAME = "signer_pin_state.json"
SIGNER_AUDIT_PREFLIGHT_RECORD_VERSION = 1
SIGNER_AUDIT_PREFLIGHT_RECORD_TYPE = (
    "frame_pilot_signer_call_audit_binding_preflight"
)
SIGNER_AUDIT_PREFLIGHT_RECORD_FIELDS = frozenset(
    {
        "record_version",
        "record_type",
        "summary",
        "summary_sha256",
    }
)
WITNESS_PIN_BUNDLE_FIELDS = (
    "signer_pin_bundle_version",
    "signer_pin_bundle_seq",
    "signer_pin_bundle_sha256",
    "signer_pin_bundle_policy_id",
    "signer_pin_bundle_signer_key_id",
)
SIGNER_PIN_STATE_LOCK_TIMEOUT = 30.0
SIGNER_PIN_STATE_FIELDS = frozenset(
    {
        "state_version",
        "bundle_seq",
        "bundle_sha256",
        "policy_id",
        "signer_key_id",
        "not_before",
        "expires_at",
        "updated_at",
    }
)
SIGNER_PIN_SIGNATURE_FIELDS = frozenset(
    {"algorithm", "key_id", "public_key", "signature"}
)
EXTERNAL_SIGNER_PROTOCOL_VERSION = 1
EXTERNAL_SIGNER_TIMEOUT = 15.0
SIGNER_CALL_AUDIT_VERSION = 2
SIGNER_CALL_AUDIT_CHAIN_VERSION = 1
SIGNER_CALL_AUDIT_ROLES = ("witness", "manifest", "anchor")
SIGNER_CALL_AUDIT_OUTCOMES = (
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
SIGNER_CALL_AUDIT_FIELDS = frozenset(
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
WITNESS_SIGNER_CALL_AUDIT_FIELDS = (
    "signer_call_audit_chain_version",
    "signer_call_audit_prefix_records",
    "signer_call_audit_prefix_head_hash",
)
GENESIS_HASH = "0" * 64
_ENTRY_FILE_RE = re.compile(r"^checkpoint_\d{8}\.json$")
_HISTORY_SEGMENT_FILE_RE = re.compile(r"^segment_\d{8}\.jsonl$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_UTC_TIMESTAMP_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z$"
)
_ANCHOR_SIGNATURE_FIELDS = (
    "anchor_signature_version",
    "signed_at",
    "witness_key_id",
    "witness_public_key",
    "signature",
)
_VERIFY_MODULE: Any | None = None


class CheckpointError(Exception):
    """检查点内容、签名或归档状态不满足安全要求。"""


class CollectorError(Exception):
    """拉取/解析检查点失败，或命令行输入不可用。"""


def _parse_utc_timestamp(value: Any, label: str) -> datetime:
    """严格解析 UTC ISO-8601 时间戳（必须 Z 结尾，最多 6 位小数秒）。"""
    if not isinstance(value, str) or not _UTC_TIMESTAMP_RE.fullmatch(value):
        raise CheckpointError(f"{label} malformed")
    fmt = "%Y-%m-%dT%H:%M:%S.%fZ" if "." in value else "%Y-%m-%dT%H:%M:%SZ"
    try:
        return datetime.strptime(value, fmt).replace(tzinfo=timezone.utc)
    except ValueError as exc:
        raise CheckpointError(f"{label} malformed") from exc


def _vab() -> Any:
    """加载同目录的 verify_audit_bundle.py，复用其规范化和 Ed25519/CRL 验签实现。"""
    global _VERIFY_MODULE
    if _VERIFY_MODULE is None:
        script_path = Path(__file__).resolve().with_name("verify_audit_bundle.py")
        spec = importlib.util.spec_from_file_location("frame_audit_verify_shared", script_path)
        if spec is None or spec.loader is None:
            raise CollectorError(f"cannot load verifier module: {script_path}")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _VERIFY_MODULE = module
    return _VERIFY_MODULE


def _canonical_json(payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_seq(value: Any) -> bool:
    return _is_int(value) and value >= 1


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _compute_archive_entry_hash(row: dict[str, Any]) -> str:
    unsigned = {key: value for key, value in row.items() if key != "entry_hash"}
    return _sha256_hex(_canonical_json(unsigned).encode("utf-8"))


def _derive_witness_key_id(public_b64: str) -> str:
    raw = base64.b64decode(public_b64, validate=True)
    return f"ed25519:{hashlib.sha256(raw).hexdigest()[:16]}"


def load_witness_signer(
    path: str | os.PathLike[str], key_id: str = ""
) -> dict[str, Any]:
    """加载采集器独立的 Ed25519 见证签名私钥（PEM / base64(PEM)）。"""
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    except ImportError as exc:  # pragma: no cover - 环境缺少依赖时给出明确错误
        raise CollectorError("cryptography package is required for witness signing") from exc
    try:
        raw_text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise CollectorError(f"failed to load witness signing key: {exc}") from exc
    text = raw_text.strip()
    if not text:
        raise CollectorError("witness signing key is empty")
    if "\\n" in text:
        text = text.replace("\\n", "\n")
    if "BEGIN" not in text:
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            decoded = ""
        if "BEGIN" in decoded:
            text = decoded
    try:
        private_key = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
    except Exception as exc:
        raise CollectorError(f"failed to parse witness signing key: {exc}") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise CollectorError("witness signing key must be an Ed25519 private key")
    raw_public = private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    public_b64 = base64.b64encode(raw_public).decode("ascii")
    resolved_key_id = key_id.strip() or _derive_witness_key_id(public_b64)
    if not _KEY_ID_RE.fullmatch(resolved_key_id):
        raise CollectorError(f"invalid witness key id: {resolved_key_id}")
    return {
        "private_key": private_key,
        "public_key": public_b64,
        "key_id": resolved_key_id,
        "custody": "file",
    }


def _split_external_signer_command(command: str, label: str) -> list[str]:
    """把外部签名器命令解析为 argv（不经过 shell，避免命令注入与转义歧义）。"""
    raw = str(command or "").strip()
    if not raw:
        raise CollectorError(f"{label} command empty")
    try:
        if os.name == "nt":
            tokens = shlex.split(raw, posix=False)
            cleaned: list[str] = []
            for token in tokens:
                if (
                    len(token) >= 2
                    and token[0] == token[-1]
                    and token[0] in ("'", '"')
                ):
                    token = token[1:-1]
                cleaned.append(token)
            argv = cleaned
        else:
            argv = shlex.split(raw, posix=True)
    except ValueError as exc:
        raise CollectorError(f"invalid {label} command: {exc}") from exc
    if not argv or any(not part for part in argv):
        raise CollectorError(f"{label} command empty")
    return argv


def _validate_external_signer_public_key(
    response: Any, label: str
) -> tuple[str, bytes]:
    if not isinstance(response, dict):
        raise CollectorError(f"{label} returned malformed response")
    protocol = response.get("protocol_version")
    if protocol != EXTERNAL_SIGNER_PROTOCOL_VERSION:
        raise CollectorError(f"{label} unsupported protocol_version: {protocol!r}")
    public_key = response.get("public_key")
    if not isinstance(public_key, str) or not public_key.strip():
        raise CollectorError(f"{label} response missing public_key")
    try:
        raw_public = base64.b64decode(public_key.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CollectorError(f"{label} returned invalid public_key") from exc
    if len(raw_public) != 32:
        raise CollectorError(f"{label} returned invalid public_key")
    return public_key.strip(), raw_public


def _signer_audit_record_hash(record: dict[str, Any]) -> str:
    """计算外部签名器调用审计记录的链式哈希（覆盖除 record_hash 外全部字段）。"""
    unsigned = {
        key: value for key, value in record.items() if key != "record_hash"
    }
    return _sha256_hex(_canonical_json(unsigned).encode("utf-8"))


def _validate_signer_audit_record(record: Any, index: int) -> str:
    """校验单条签名器调用审计记录并返回其 record_hash。"""
    if not isinstance(record, dict):
        raise CheckpointError(f"line {index}: record must be a JSON object")
    fields = set(record.keys())
    missing = sorted(SIGNER_CALL_AUDIT_FIELDS - fields)
    extra = sorted(fields - SIGNER_CALL_AUDIT_FIELDS)
    if missing or extra:
        details: list[str] = []
        if missing:
            details.append("missing fields: " + ", ".join(missing))
        if extra:
            details.append("unexpected fields: " + ", ".join(extra))
        raise CheckpointError(f"line {index}: " + "; ".join(details))
    if record["audit_version"] != SIGNER_CALL_AUDIT_VERSION:
        raise CheckpointError(
            f"line {index}: unsupported audit_version: {record['audit_version']!r}"
        )
    recorded_at = record["recorded_at"]
    if not isinstance(recorded_at, str) or not _UTC_TIMESTAMP_RE.fullmatch(recorded_at):
        raise CheckpointError(f"line {index}: recorded_at malformed")
    try:
        fmt = (
            "%Y-%m-%dT%H:%M:%S.%fZ"
            if "." in recorded_at
            else "%Y-%m-%dT%H:%M:%SZ"
        )
        datetime.strptime(recorded_at, fmt)
    except ValueError as exc:
        raise CheckpointError(f"line {index}: recorded_at malformed") from exc
    role = record["role"]
    if role not in SIGNER_CALL_AUDIT_ROLES:
        raise CheckpointError(f"line {index}: unsupported role: {role!r}")
    operation = record["operation"]
    if operation not in ("describe", "sign"):
        raise CheckpointError(
            f"line {index}: unsupported operation: {operation!r}"
        )
    outcome = record["outcome"]
    if outcome not in SIGNER_CALL_AUDIT_OUTCOMES:
        raise CheckpointError(f"line {index}: unsupported outcome: {outcome!r}")
    exit_code = record["exit_code"]
    if exit_code is not None and not _is_int(exit_code):
        raise CheckpointError(f"line {index}: exit_code must be an integer or null")
    duration_ms = record["duration_ms"]
    if not _is_int(duration_ms) or duration_ms < 0:
        raise CheckpointError(
            f"line {index}: duration_ms must be a non-negative integer"
        )
    key_id = record["key_id"]
    if key_id is not None and (
        not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id)
    ):
        raise CheckpointError(f"line {index}: key_id malformed")
    command = record["command"]
    if (
        not isinstance(command, str)
        or not command.strip()
        or "\n" in command
        or "\r" in command
    ):
        raise CheckpointError(f"line {index}: command malformed")
    if outcome == "denied_budget":
        if exit_code is not None:
            raise CheckpointError(
                f"line {index}: denied_budget record must have exit_code null"
            )
        if duration_ms != 0:
            raise CheckpointError(
                f"line {index}: denied_budget record must have duration_ms 0"
            )
        if key_id is not None:
            raise CheckpointError(
                f"line {index}: denied_budget record must have key_id null"
            )
    else:
        if operation == "describe":
            if key_id is not None:
                raise CheckpointError(
                    f"line {index}: describe record must have key_id null"
                )
        else:
            if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
                raise CheckpointError(
                    f"line {index}: sign record key_id malformed"
                )
        if outcome == "ok":
            if exit_code != 0:
                raise CheckpointError(
                    f"line {index}: ok record must have exit_code 0"
                )
        elif outcome == "nonzero_exit":
            if not _is_int(exit_code) or exit_code == 0:
                raise CheckpointError(
                    f"line {index}: nonzero_exit record must have non-zero exit_code"
                )
        elif outcome in ("timeout", "os_error"):
            if exit_code is not None:
                raise CheckpointError(
                    f"line {index}: {outcome} record must have exit_code null"
                )
        else:
            if exit_code != 0:
                raise CheckpointError(
                    f"line {index}: {outcome} record must have exit_code 0"
                )
    prev_hash = record["prev_hash"]
    if not _is_hex64(prev_hash):
        raise CheckpointError(
            f"line {index}: prev_hash must be 64 lowercase hex characters"
        )
    record_hash = record["record_hash"]
    if not _is_hex64(record_hash):
        raise CheckpointError(
            f"line {index}: record_hash must be 64 lowercase hex characters"
        )
    computed = _signer_audit_record_hash(record)
    if record_hash != computed:
        raise CheckpointError(f"line {index}: record_hash mismatch")
    return record_hash


def _validate_signer_audit_log_hashes(
    text: str, *, allow_empty: bool = True
) -> list[str]:
    """校验完整审计日志哈希链，按顺序返回每条记录的 record_hash。"""
    if text == "":
        if allow_empty:
            return []
        raise CheckpointError("audit log is empty")
    if not text.endswith("\n"):
        raise CheckpointError("truncated final line: missing trailing newline")
    lines = text.splitlines()
    expected_prev = GENESIS_HASH
    hashes: list[str] = []
    for index, line in enumerate(lines, 1):
        if not line.strip():
            raise CheckpointError(f"line {index}: blank line")
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise CheckpointError(
                f"line {index}: invalid JSON: {exc.msg}"
            ) from exc
        record_hash = _validate_signer_audit_record(record, index)
        prev_hash = record["prev_hash"]
        if prev_hash != expected_prev:
            raise CheckpointError(
                f"line {index}: prev_hash mismatch: expected {expected_prev}, "
                f"got {prev_hash}"
            )
        expected_prev = record_hash
        hashes.append(record_hash)
    return hashes


def _validate_signer_audit_log_text(
    text: str, *, allow_empty: bool = True
) -> tuple[int, str, str | None]:
    """校验完整审计日志文本的哈希链，返回 (记录数, 创世哈希, 链头哈希)。"""
    hashes = _validate_signer_audit_log_hashes(text, allow_empty=allow_empty)
    return len(hashes), GENESIS_HASH, (hashes[-1] if hashes else None)


def _normalize_signer_audit_prefix(prefix: Any) -> dict[str, Any]:
    """校验并规范化待绑定的审计日志前缀快照。"""
    if not isinstance(prefix, dict):
        raise CheckpointError("signer call audit prefix must be an object")
    version = prefix.get("chain_version")
    if version != SIGNER_CALL_AUDIT_CHAIN_VERSION:
        raise CheckpointError(
            f"unsupported signer call audit chain_version: {version!r}"
        )
    records = prefix.get("records")
    if not _is_int(records) or records < 0:
        raise CheckpointError(
            "signer call audit prefix records must be a non-negative integer"
        )
    head_hash = prefix.get("head_hash")
    if not _is_hex64(head_hash):
        raise CheckpointError(
            "signer call audit prefix head_hash must be 64 lowercase hex characters"
        )
    if records == 0 and head_hash != GENESIS_HASH:
        raise CheckpointError(
            "signer call audit prefix head_hash must be genesis hash for zero records"
        )
    if records > 0 and head_hash == GENESIS_HASH:
        raise CheckpointError(
            "signer call audit prefix head_hash cannot be genesis hash "
            "for non-zero records"
        )
    return {
        "chain_version": SIGNER_CALL_AUDIT_CHAIN_VERSION,
        "records": int(records),
        "head_hash": head_hash,
    }


def _witness_signer_call_audit_fields(prefix: Any) -> dict[str, Any]:
    normalized = _normalize_signer_audit_prefix(prefix)
    return {
        "signer_call_audit_chain_version": normalized["chain_version"],
        "signer_call_audit_prefix_records": normalized["records"],
        "signer_call_audit_prefix_head_hash": normalized["head_hash"],
    }


def _witness_signer_call_audit_from_doc(
    doc: Any, label: str = "witness"
) -> dict[str, Any] | None:
    """解析 witness 或锚点中可选的审计日志前缀绑定；部分出现或格式错误即拒绝。"""
    if not isinstance(doc, dict):
        return None
    present = [
        field for field in WITNESS_SIGNER_CALL_AUDIT_FIELDS if field in doc
    ]
    if not present:
        return None
    missing = [
        field for field in WITNESS_SIGNER_CALL_AUDIT_FIELDS if field not in doc
    ]
    if missing:
        raise CheckpointError(f"{label} {missing[0]} missing")
    try:
        return _normalize_signer_audit_prefix(
            {
                "chain_version": doc["signer_call_audit_chain_version"],
                "records": doc["signer_call_audit_prefix_records"],
                "head_hash": doc["signer_call_audit_prefix_head_hash"],
            }
        )
    except CheckpointError as exc:
        raise CheckpointError(f"{label} {exc}") from exc


class _SignerCallAuditRecorder:
    """记录外部签名器每次调用事件，并限制单次采集的命令调用次数。"""

    def __init__(
        self,
        *,
        log_path: str = "",
        max_calls: int = 0,
        validate_existing: bool = True,
    ) -> None:
        self.log_path = str(log_path or "").strip()
        self.max_calls = int(max_calls)
        self._executed = 0
        self._successful = 0
        self._failed = 0
        self._denied = 0
        self._records = 0
        self._prev_hash = GENESIS_HASH
        self._chain_records = 0
        self._chain_head_hash: str | None = None
        self._chain_hashes: list[str] = []
        self._by_role: dict[str, dict[str, int]] = {
            role: {"calls": 0, "successful": 0, "failed": 0, "denied": 0}
            for role in SIGNER_CALL_AUDIT_ROLES
        }
        if self.log_path and validate_existing:
            self._load_existing_chain()

    def _load_existing_chain(self) -> None:
        target = Path(self.log_path).expanduser()
        if not target.exists():
            return
        if target.is_dir():
            raise CollectorError(
                f"failed to read witness signer audit log: {target} is a directory"
            )
        try:
            raw = target.read_bytes()
        except OSError as exc:
            raise CollectorError(
                f"failed to read witness signer audit log: {exc}"
            ) from exc
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CollectorError(
                "witness signer audit log chain invalid: line 1: invalid UTF-8"
            ) from exc
        try:
            hashes = _validate_signer_audit_log_hashes(text, allow_empty=True)
        except CheckpointError as exc:
            raise CollectorError(
                f"witness signer audit log chain invalid: {exc}"
            ) from exc
        self._chain_hashes = hashes
        self._chain_records = len(hashes)
        head = hashes[-1] if hashes else None
        self._chain_head_hash = head
        self._prev_hash = head or GENESIS_HASH

    def _bucket(self, role: str) -> dict[str, int]:
        key = role if role in self._by_role else "witness"
        return self._by_role[key]

    def _append(self, record: dict[str, Any]) -> None:
        if not self.log_path:
            return
        chained = dict(record)
        chained["prev_hash"] = self._prev_hash
        record_hash = _signer_audit_record_hash(chained)
        chained["record_hash"] = record_hash
        target = Path(self.log_path).expanduser()
        line = (
            json.dumps(
                chained,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            )
            + "\n"
        )
        data = line.encode("utf-8")
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            flags = (
                os.O_WRONLY
                | os.O_CREAT
                | os.O_APPEND
                | getattr(os, "O_BINARY", 0)
            )
            fd = os.open(target, flags, 0o600)
            try:
                written = 0
                while written < len(data):
                    chunk = os.write(fd, data[written:])
                    if chunk <= 0:
                        raise OSError("short write while appending audit record")
                    written += chunk
                os.fsync(fd)
            finally:
                os.close(fd)
        except OSError as exc:
            raise CollectorError(
                f"failed to write witness signer audit log: {exc}"
            ) from exc
        self._prev_hash = record_hash
        self._chain_head_hash = record_hash
        self._chain_hashes.append(record_hash)
        self._chain_records += 1
        self._records += 1

    def ensure_minimum_budget(self, required_future_calls: int) -> None:
        """在拉取前确认剩余预算足以覆盖本次采集的最坏签名调用数。"""
        if (
            self.max_calls
            and self._executed + max(0, int(required_future_calls)) > self.max_calls
        ):
            raise CollectorError(
                f"witness signer call budget exceeded: limit {self.max_calls}"
            )

    def prefix_snapshot(self) -> dict[str, Any] | None:
        """返回当前审计链前缀快照，供 witness/锚点签名绑定；未启用日志返回 None。"""
        if not self.log_path:
            return None
        return {
            "chain_version": SIGNER_CALL_AUDIT_CHAIN_VERSION,
            "records": self._chain_records,
            "head_hash": self._chain_head_hash or GENESIS_HASH,
        }

    def verify_existing_binding(
        self, binding: dict[str, Any], *, source: str = "witness"
    ) -> dict[str, Any]:
        """校验既有签名绑定的前缀条数与链头；不匹配时在启动期失败关闭。"""
        try:
            prefix = _normalize_signer_audit_prefix(binding)
        except CheckpointError as exc:
            raise CollectorError(
                f"signer call audit binding invalid ({source}): {exc}"
            ) from exc
        if not self.log_path:
            raise CollectorError(
                "signer call audit log binding requires "
                f"--witness-signer-audit-log ({source})"
            )
        total = len(self._chain_hashes)
        records = prefix["records"]
        if total < records:
            raise CollectorError(
                f"signer call audit log binding incomplete ({source}): "
                f"log has {total} records, binding requires {records}"
            )
        actual = GENESIS_HASH if records == 0 else self._chain_hashes[records - 1]
        if actual != prefix["head_hash"]:
            raise CollectorError(
                f"signer call audit log binding mismatch ({source}): "
                f"record {records} expected {prefix['head_hash']}, got {actual}"
            )
        return {
            "source": source,
            "records": records,
            "head_hash": actual,
            "valid": True,
        }

    def reserve(self, role: str, operation: str, command: str) -> None:
        """执行前占用调用预算；超限时记录 denied_budget 并立即失败关闭。"""
        bucket = self._bucket(role)
        if self.max_calls and self._executed >= self.max_calls:
            self._denied += 1
            bucket["denied"] += 1
            self._append(
                {
                    "audit_version": SIGNER_CALL_AUDIT_VERSION,
                    "recorded_at": datetime.now(timezone.utc)
                    .isoformat()
                    .replace("+00:00", "Z"),
                    "role": role,
                    "operation": operation,
                    "outcome": "denied_budget",
                    "exit_code": None,
                    "duration_ms": 0,
                    "key_id": None,
                    "command": command,
                }
            )
            raise CollectorError(
                f"witness signer call budget exceeded: limit {self.max_calls}"
            )
        self._executed += 1
        bucket["calls"] += 1

    def complete(
        self,
        *,
        role: str,
        operation: str,
        outcome: str,
        duration_ms: int,
        exit_code: int | None,
        key_id: str | None,
        command: str,
    ) -> None:
        bucket = self._bucket(role)
        if outcome == "ok":
            self._successful += 1
            bucket["successful"] += 1
        else:
            self._failed += 1
            bucket["failed"] += 1
        self._append(
            {
                "audit_version": SIGNER_CALL_AUDIT_VERSION,
                "recorded_at": datetime.now(timezone.utc)
                .isoformat()
                .replace("+00:00", "Z"),
                "role": role,
                "operation": operation,
                "outcome": outcome,
                "exit_code": exit_code,
                "duration_ms": max(0, int(duration_ms)),
                "key_id": key_id,
                "command": command,
            }
        )

    def summary(self) -> dict[str, Any]:
        return {
            "audit_version": SIGNER_CALL_AUDIT_VERSION,
            "log_enabled": bool(self.log_path),
            "log_path": self.log_path or None,
            "max_calls": self.max_calls,
            "total_calls": self._executed,
            "successful_calls": self._successful,
            "failed_calls": self._failed,
            "denied_calls": self._denied,
            "records_written": self._records,
            "chain_version": SIGNER_CALL_AUDIT_CHAIN_VERSION,
            "chain_genesis_hash": GENESIS_HASH,
            "chain_head_hash": self._chain_head_hash,
            "chain_length": self._chain_records,
            "by_role": {
                role: dict(counts) for role, counts in self._by_role.items()
            },
        }


def _parse_signer_max_calls(raw: Any) -> int:
    if raw is None or raw == "":
        return 0
    if isinstance(raw, bool):
        raise CollectorError(
            "--witness-signer-max-calls must be a non-negative integer"
        )
    if isinstance(raw, int):
        value = raw
    elif isinstance(raw, str):
        text = raw.strip()
        if not text:
            return 0
        try:
            value = int(text, 10)
        except ValueError as exc:
            raise CollectorError(
                "--witness-signer-max-calls must be a non-negative integer"
            ) from exc
    else:
        raise CollectorError(
            "--witness-signer-max-calls must be a non-negative integer"
        )
    if value < 0:
        raise CollectorError(
            "--witness-signer-max-calls must be a non-negative integer"
        )
    return value


class _ExternalEd25519Key:
    """通过独立进程 stdin/stdout JSON 协议调用 Ed25519 外部签名器。"""

    def __init__(
        self,
        argv: list[str],
        label: str,
        *,
        key_id: str = "",
        timeout: float = EXTERNAL_SIGNER_TIMEOUT,
        audit: _SignerCallAuditRecorder | None = None,
        role: str = "witness",
    ) -> None:
        self.argv = argv
        self.label = label
        self.timeout = timeout
        self.audit = audit
        self.role = role
        self.command_name = os.path.basename(argv[0]) if argv else ""
        described = self._invoke(
            {
                "operation": "describe",
                "protocol_version": EXTERNAL_SIGNER_PROTOCOL_VERSION,
            }
        )
        public_key, raw_public = _validate_external_signer_public_key(
            described, label
        )
        try:
            derived_key_id = _derive_witness_key_id(public_key)
        except (binascii.Error, ValueError) as exc:
            raise CollectorError(f"{label} returned invalid public_key") from exc
        resolved_key_id = str(key_id or "").strip() or derived_key_id
        if not _KEY_ID_RE.fullmatch(resolved_key_id):
            raise CollectorError(f"invalid witness key id: {resolved_key_id}")
        reported_key_id = described.get("key_id")
        if (
            isinstance(reported_key_id, str)
            and reported_key_id.strip()
            and reported_key_id.strip() != resolved_key_id
        ):
            raise CollectorError(
                f"{label} key_id mismatch: {reported_key_id.strip()} != {resolved_key_id}"
            )
        self.public_key = public_key
        self.raw_public_key = raw_public
        self.key_id = resolved_key_id

    def _invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        operation = str(request.get("operation") or "unknown")
        started = time.monotonic()
        if self.audit is not None:
            self.audit.reserve(self.role, operation, self.command_name)
        outcome = "ok"
        exit_code: int | None = None
        try:
            payload = (
                json.dumps(request, ensure_ascii=False, separators=(",", ":"))
                + "\n"
            )
            try:
                proc = subprocess.run(
                    self.argv,
                    input=payload,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=self.timeout,
                )
            except subprocess.TimeoutExpired as exc:
                outcome = "timeout"
                raise CollectorError(f"{self.label} timed out") from exc
            except OSError as exc:
                outcome = "os_error"
                raise CollectorError(
                    f"{self.label} invocation failed: {exc}"
                ) from exc
            exit_code = proc.returncode
            if proc.returncode != 0:
                outcome = "nonzero_exit"
                detail = " ".join(
                    (proc.stderr or proc.stdout or "").split()
                )[:300]
                suffix = f": {detail}" if detail else ""
                raise CollectorError(
                    f"{self.label} exited with code {proc.returncode}{suffix}"
                )
            output = (proc.stdout or "").strip()
            if not output:
                outcome = "empty_response"
                raise CollectorError(f"{self.label} returned empty response")
            try:
                parsed = json.loads(output)
            except json.JSONDecodeError as exc:
                outcome = "invalid_json"
                raise CollectorError(f"{self.label} returned invalid JSON") from exc
            if not isinstance(parsed, dict):
                outcome = "malformed_response"
                raise CollectorError(f"{self.label} returned malformed response")
            protocol = parsed.get("protocol_version")
            if protocol != EXTERNAL_SIGNER_PROTOCOL_VERSION:
                outcome = "unsupported_protocol"
                raise CollectorError(
                    f"{self.label} unsupported protocol_version: {protocol!r}"
                )
            return parsed
        finally:
            if self.audit is not None:
                self.audit.complete(
                    role=self.role,
                    operation=operation,
                    outcome=outcome,
                    duration_ms=int((time.monotonic() - started) * 1000),
                    exit_code=exit_code,
                    key_id=getattr(self, "key_id", None),
                    command=self.command_name,
                )

    def sign(self, data: bytes) -> bytes:
        if not isinstance(data, (bytes, bytearray)):
            raise CollectorError(f"{self.label} signing payload must be bytes")
        response = self._invoke(
            {
                "operation": "sign",
                "protocol_version": EXTERNAL_SIGNER_PROTOCOL_VERSION,
                "algorithm": "ed25519",
                "payload": base64.b64encode(bytes(data)).decode("ascii"),
            }
        )
        public_key, raw_public = _validate_external_signer_public_key(
            response, self.label
        )
        if public_key != self.public_key or raw_public != self.raw_public_key:
            raise CollectorError(
                f"{self.label} public key changed between describe and sign"
            )
        reported_key_id = response.get("key_id")
        if (
            isinstance(reported_key_id, str)
            and reported_key_id.strip()
            and reported_key_id.strip() != self.key_id
        ):
            raise CollectorError(
                f"{self.label} key_id changed between describe and sign"
            )
        signature_b64 = response.get("signature")
        if not isinstance(signature_b64, str) or not signature_b64.strip():
            raise CollectorError(f"{self.label} response missing signature")
        try:
            signature = base64.b64decode(signature_b64.strip(), validate=True)
        except (binascii.Error, ValueError) as exc:
            raise CollectorError(f"{self.label} returned invalid signature") from exc
        if len(signature) != 64:
            raise CollectorError(f"{self.label} returned invalid signature")
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import (
                Ed25519PublicKey,
            )

            Ed25519PublicKey.from_public_bytes(raw_public).verify(
                signature, bytes(data)
            )
        except Exception as exc:
            raise CollectorError(f"{self.label} returned invalid signature") from exc
        return signature


def load_external_witness_signer(
    command: str,
    label: str = "external witness signer",
    key_id: str = "",
    *,
    timeout: float = EXTERNAL_SIGNER_TIMEOUT,
    audit: _SignerCallAuditRecorder | None = None,
    role: str = "witness",
) -> dict[str, Any]:
    """加载进程外 Ed25519 签名器，采集器进程全程不接触私钥材料。"""
    argv = _split_external_signer_command(command, label)
    signer = _ExternalEd25519Key(
        argv,
        label,
        key_id=key_id,
        timeout=timeout,
        audit=audit,
        role=role,
    )
    return {
        "private_key": signer,
        "public_key": signer.public_key,
        "key_id": signer.key_id,
        "custody": "external",
    }


def _role_trust_keys(
    role_public_keys: list[str] | tuple[str, ...],
    fallback_public_keys: list[str] | tuple[str, ...],
    *,
    signer: dict[str, Any] | None = None,
) -> list[str]:
    """解析角色信任公钥：显式角色列表优先，否则回退共享见证列表，并追加当前角色签名公钥。"""
    keys = list(role_public_keys) if role_public_keys else list(fallback_public_keys)
    if signer is not None and signer["public_key"] not in keys:
        keys.append(signer["public_key"])
    return keys


def _normalize_role_separation_policy(policy: Any) -> str:
    """校验角色分离策略取值，仅允许 compat / strict。"""
    resolved = str(policy or "compat").strip().lower()
    if resolved not in ROLE_SEPARATION_POLICIES:
        raise CheckpointError(
            f"unsupported witness role separation policy: {policy!r}"
        )
    return resolved


def _normalize_key_custody_policy(policy: Any) -> str:
    """校验密钥托管策略取值，仅允许 any / external。"""
    resolved = str(policy or "any").strip().lower()
    if resolved not in KEY_CUSTODY_POLICIES:
        raise CheckpointError(
            f"unsupported witness key custody policy: {policy!r}"
        )
    return resolved


def _external_key_custody_errors(
    witness_signer: dict[str, Any] | None,
    manifest_signer: dict[str, Any] | None,
    anchor_signer: dict[str, Any] | None,
) -> list[str]:
    """检查活动签名角色是否均由进程外签名器托管。"""
    errors: list[str] = []
    for role, signer in (
        ("witness", witness_signer),
        ("manifest", manifest_signer),
        ("anchor", anchor_signer),
    ):
        if signer is None:
            if role == "witness":
                errors.append("witness signer with external custody")
            continue
        custody = str(signer.get("custody") or "unknown")
        if custody != "external":
            errors.append(
                f"{role} signer with external custody (found {custody})"
            )
    return errors


def _normalize_key_pin_policy(policy: Any) -> str:
    """校验签名器公钥钉扎策略取值，仅允许 any / pinned。"""
    resolved = str(policy or "any").strip().lower()
    if resolved not in KEY_PIN_POLICIES:
        raise CheckpointError(
            f"unsupported witness key pin policy: {policy!r}"
        )
    return resolved


def _normalize_ed25519_public_key_b64(value: Any, label: str) -> str:
    """把 PEM 或 Base64 原始 Ed25519 公钥统一规范化为 Base64 原始 32 字节。"""
    if not isinstance(value, str) or not value.strip():
        raise CheckpointError(f"{label} is empty")
    vab = _vab()
    try:
        key = vab._load_ed25519_public_key(value.strip())
        return str(vab._raw_public_key_b64(key))
    except Exception as exc:
        raise CheckpointError(f"invalid {label}: {exc}") from exc


def _normalize_signer_pin_public_keys(
    values: list[str] | tuple[str, ...] | None,
    label: str,
) -> list[str]:
    """规范化并去重角色签名器钉扎公钥列表。"""
    resolved: list[str] = []
    for value in values or ():
        public_b64 = _normalize_ed25519_public_key_b64(value, label)
        if public_b64 not in resolved:
            resolved.append(public_b64)
    return resolved


def _parse_pin_bundle_timestamp(value: Any, field: str) -> datetime:
    """解析签名钉扎清单中的严格 UTC ISO-8601 时间戳。"""
    if not isinstance(value, str) or not value.strip():
        raise CheckpointError(f"pin bundle {field} is missing")
    text = value.strip()
    normalized = text[:-1] + "+00:00" if text.endswith("Z") else text
    try:
        parsed = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise CheckpointError(f"invalid pin bundle {field}: {exc}") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(parsed):
        raise CheckpointError(f"pin bundle {field} must use UTC")
    return parsed.astimezone(timezone.utc)


def _pin_bundle_unsigned_bytes(bundle: dict[str, Any]) -> bytes:
    """返回排除 signature 字段后的规范 JSON 字节，用于验签与指纹计算。"""
    unsigned = {key: value for key, value in bundle.items() if key != "signature"}
    return _canonical_json(unsigned).encode("utf-8")


def _normalize_pin_bundle_pins(raw_pins: Any) -> dict[str, list[str]]:
    """校验并规范化签名钉扎清单中的三角色钉扎公钥。"""
    if not isinstance(raw_pins, dict):
        raise CheckpointError("pin bundle pins must be an object")
    unknown_roles = sorted(set(raw_pins) - set(SIGNER_PIN_BUNDLE_ROLES))
    if unknown_roles:
        raise CheckpointError(
            f"pin bundle has unknown role: {unknown_roles[0]}"
        )
    resolved: dict[str, list[str]] = {}
    for role in SIGNER_PIN_BUNDLE_ROLES:
        raw_values = raw_pins.get(role, [])
        if not isinstance(raw_values, list):
            raise CheckpointError(f"pin bundle {role} pins must be a list")
        resolved[role] = _normalize_signer_pin_public_keys(
            raw_values, f"pin bundle {role} pin"
        )
    return resolved


def _load_signer_pin_bundle(
    path: str | os.PathLike[str],
    *,
    trust_public_keys: list[str] | tuple[str, ...],
    now: datetime | None = None,
) -> dict[str, Any]:
    """读取并验证带 Ed25519 签名与有效期窗口的版本化钉扎策略清单。"""
    trusted = _normalize_signer_pin_public_keys(
        trust_public_keys, "pin bundle trust public key"
    )
    if not trusted:
        raise CheckpointError(
            "signed pin bundle requires at least one --witness-signer-pin-trust-public-key"
        )
    try:
        raw_text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise CheckpointError(f"failed to load pin bundle: {exc}") from exc
    try:
        bundle = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise CheckpointError(f"invalid pin bundle JSON: {exc}") from exc
    if not isinstance(bundle, dict):
        raise CheckpointError("pin bundle must be a JSON object")
    unknown_fields = sorted(set(bundle) - SIGNER_PIN_BUNDLE_FIELDS)
    if unknown_fields:
        raise CheckpointError(
            f"pin bundle contains unknown field: {unknown_fields[0]}"
        )
    if bundle.get("bundle_version") != SIGNER_PIN_BUNDLE_VERSION:
        raise CheckpointError(
            "unsupported pin bundle_version: "
            f"{bundle.get('bundle_version')!r}"
        )
    raw_bundle_seq = bundle.get("bundle_seq", 0)
    if (
        isinstance(raw_bundle_seq, bool)
        or not isinstance(raw_bundle_seq, int)
        or raw_bundle_seq < 0
    ):
        raise CheckpointError(
            "pin bundle bundle_seq must be a non-negative integer"
        )
    bundle_seq = raw_bundle_seq
    policy_id = bundle.get("policy_id")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise CheckpointError("pin bundle policy_id is missing")
    raw_policy = bundle.get("key_pin_policy")
    if not isinstance(raw_policy, str) or raw_policy not in KEY_PIN_POLICIES:
        raise CheckpointError("pin bundle key_pin_policy must be any or pinned")
    policy = raw_policy
    issued_at = _parse_pin_bundle_timestamp(bundle.get("issued_at"), "issued_at")
    not_before = _parse_pin_bundle_timestamp(
        bundle.get("not_before"), "not_before"
    )
    expires_at = _parse_pin_bundle_timestamp(
        bundle.get("expires_at"), "expires_at"
    )
    if not_before >= expires_at:
        raise CheckpointError("pin bundle not_before must be earlier than expires_at")
    if issued_at > expires_at:
        raise CheckpointError("pin bundle issued_at must not be after expires_at")
    approval = bundle.get("approval")
    if approval is not None and not isinstance(approval, dict):
        raise CheckpointError("pin bundle approval must be an object when present")
    pins = _normalize_pin_bundle_pins(bundle.get("pins"))
    signature = bundle.get("signature")
    if not isinstance(signature, dict):
        raise CheckpointError("pin bundle signature is missing")
    unknown_sig_fields = sorted(set(signature) - SIGNER_PIN_SIGNATURE_FIELDS)
    if unknown_sig_fields:
        raise CheckpointError(
            f"pin bundle signature contains unknown field: {unknown_sig_fields[0]}"
        )
    if signature.get("algorithm") != "ed25519":
        raise CheckpointError("pin bundle signature algorithm must be ed25519")
    signer_public_b64 = _normalize_ed25519_public_key_b64(
        signature.get("public_key"), "pin bundle signature public key"
    )
    signer_key_id = _derive_witness_key_id(signer_public_b64)
    if signature.get("key_id") != signer_key_id:
        raise CheckpointError(
            "pin bundle signature key_id does not match public_key"
        )
    if signer_public_b64 not in trusted:
        raise CheckpointError(
            "pin bundle signer public key is not trusted "
            f"({signer_key_id})"
        )
    raw_signature = signature.get("signature")
    if not isinstance(raw_signature, str) or not raw_signature.strip():
        raise CheckpointError("pin bundle signature value is missing")
    try:
        signature_bytes = base64.b64decode(raw_signature.strip(), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise CheckpointError(
            f"invalid pin bundle signature encoding: {exc}"
        ) from exc
    if len(signature_bytes) != 64:
        raise CheckpointError("pin bundle signature must be 64 bytes")
    unsigned_bytes = _pin_bundle_unsigned_bytes(bundle)
    try:
        vab = _vab()
        key = vab._load_ed25519_public_key(signer_public_b64)
        key.verify(signature_bytes, unsigned_bytes)
    except Exception as exc:
        raise CheckpointError("pin bundle signature verification failed") from exc
    reference_time = now or datetime.now(timezone.utc)
    if reference_time.tzinfo is None:
        reference_time = reference_time.replace(tzinfo=timezone.utc)
    reference_time = reference_time.astimezone(timezone.utc)
    if reference_time < not_before:
        raise CheckpointError(
            "pin bundle not yet valid until "
            f"{not_before.isoformat().replace('+00:00', 'Z')}"
        )
    if reference_time > expires_at:
        raise CheckpointError(
            "pin bundle expired at "
            f"{expires_at.isoformat().replace('+00:00', 'Z')}"
        )
    bundle_sha256 = _sha256_hex(unsigned_bytes)
    meta = {
        "policy_id": policy_id.strip(),
        "bundle_version": SIGNER_PIN_BUNDLE_VERSION,
        "bundle_seq": bundle_seq,
        "key_pin_policy": policy,
        "bundle_sha256": bundle_sha256,
        "signer_key_id": signer_key_id,
        "issued_at": issued_at.isoformat().replace("+00:00", "Z"),
        "not_before": not_before.isoformat().replace("+00:00", "Z"),
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        "pin_counts": {role: len(pins[role]) for role in SIGNER_PIN_BUNDLE_ROLES},
    }
    return {"pins": pins, "meta": meta, "key_pin_policy": policy}


def _load_signer_pin_state(
    path: str | os.PathLike[str],
) -> dict[str, Any] | None:
    """读取最近一次成功采集接受的钉扎清单序号状态；文件不存在视为首次使用。"""
    target = Path(path)
    if not target.exists():
        return None
    try:
        raw_text = target.read_text(encoding="utf-8")
    except OSError as exc:
        raise CheckpointError(f"failed to load pin bundle state: {exc}") from exc
    try:
        state = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise CheckpointError(f"invalid pin bundle state JSON: {exc}") from exc
    if not isinstance(state, dict):
        raise CheckpointError("pin bundle state must be a JSON object")
    unknown_fields = sorted(set(state) - SIGNER_PIN_STATE_FIELDS)
    if unknown_fields:
        raise CheckpointError(
            f"pin bundle state contains unknown field: {unknown_fields[0]}"
        )
    missing_fields = sorted(SIGNER_PIN_STATE_FIELDS - set(state))
    if missing_fields:
        raise CheckpointError(
            f"pin bundle state missing field: {missing_fields[0]}"
        )
    if state.get("state_version") != SIGNER_PIN_STATE_VERSION:
        raise CheckpointError(
            "unsupported pin bundle state_version: "
            f"{state.get('state_version')!r}"
        )
    raw_seq = state.get("bundle_seq")
    if isinstance(raw_seq, bool) or not isinstance(raw_seq, int) or raw_seq < 0:
        raise CheckpointError(
            "pin bundle state bundle_seq must be a non-negative integer"
        )
    bundle_sha256 = state.get("bundle_sha256")
    if not isinstance(bundle_sha256, str) or not _HEX64_RE.match(bundle_sha256):
        raise CheckpointError(
            "pin bundle state bundle_sha256 must be 64 lowercase hex characters"
        )
    policy_id = state.get("policy_id")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise CheckpointError("pin bundle state policy_id is missing")
    signer_key_id = state.get("signer_key_id")
    if not isinstance(signer_key_id, str) or not signer_key_id.strip():
        raise CheckpointError("pin bundle state signer_key_id is missing")
    not_before = _parse_pin_bundle_timestamp(
        state.get("not_before"), "state not_before"
    )
    expires_at = _parse_pin_bundle_timestamp(
        state.get("expires_at"), "state expires_at"
    )
    if not_before >= expires_at:
        raise CheckpointError(
            "pin bundle state not_before must be earlier than expires_at"
        )
    updated_at = _parse_pin_bundle_timestamp(
        state.get("updated_at"), "state updated_at"
    )
    return {
        "state_version": SIGNER_PIN_STATE_VERSION,
        "bundle_seq": raw_seq,
        "bundle_sha256": bundle_sha256,
        "policy_id": policy_id.strip(),
        "signer_key_id": signer_key_id,
        "not_before": not_before.isoformat().replace("+00:00", "Z"),
        "expires_at": expires_at.isoformat().replace("+00:00", "Z"),
        "updated_at": updated_at.isoformat().replace("+00:00", "Z"),
    }


def _evaluate_pin_bundle_replay(
    meta: dict[str, Any], state: dict[str, Any] | None
) -> str:
    """比对清单单调序号，返回 initialized/unchanged/advanced 或拒绝重放。"""
    if state is None:
        return "initialized"
    bundle_seq = int(meta["bundle_seq"])
    accepted_seq = int(state["bundle_seq"])
    if bundle_seq < accepted_seq:
        raise CheckpointError(
            "pin bundle replay detected: bundle_seq "
            f"{bundle_seq} is lower than accepted {accepted_seq}"
        )
    if bundle_seq == accepted_seq:
        if meta["bundle_sha256"] != state["bundle_sha256"]:
            raise CheckpointError(
                "pin bundle sequence divergence detected at bundle_seq "
                f"{bundle_seq}"
            )
        return "unchanged"
    return "advanced"


def _load_latest_witness_pin_bundle_binding(
    out_dir: str | os.PathLike[str],
) -> dict[str, Any] | None:
    """从归档最新见证记录向前查找最近的钉扎清单绑定高水位（即使状态文件丢失/回滚）。"""
    out = Path(out_dir)

    def _binding_from_text(text: str, label: str) -> dict[str, Any] | None:
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise CheckpointError(
                f"failed to read witness pin bundle binding ({label}): {exc}"
            ) from exc
        return _witness_pin_bundle_from_doc(doc)

    witness_path = out / WITNESS_NAME
    if witness_path.exists():
        try:
            text = witness_path.read_text(encoding="utf-8")
        except OSError as exc:
            raise CheckpointError(
                f"failed to read witness pin bundle binding ({WITNESS_NAME}): {exc}"
            ) from exc
        binding = _binding_from_text(text, WITNESS_NAME)
        if binding is not None:
            return binding
    history_path = out / WITNESS_HISTORY_NAME
    if history_path.exists():
        try:
            lines = history_path.read_text(encoding="utf-8").splitlines()
        except OSError as exc:
            raise CheckpointError(
                f"failed to read witness pin bundle binding ({WITNESS_HISTORY_NAME}): {exc}"
            ) from exc
        for line in reversed(lines):
            if not line.strip():
                continue
            binding = _binding_from_text(line, WITNESS_HISTORY_NAME)
            if binding is not None:
                return binding
    manifest_path = out / WITNESS_HISTORY_MANIFEST_NAME
    if manifest_path.exists():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CheckpointError(
                "failed to read witness pin bundle binding "
                f"({WITNESS_HISTORY_MANIFEST_NAME}): {exc}"
            ) from exc
        segments = manifest.get("segments") if isinstance(manifest, dict) else None
        if isinstance(segments, list):
            seg_dir = out / WITNESS_HISTORY_SEGMENTS_DIR
            for segment in reversed(segments):
                if not isinstance(segment, dict):
                    continue
                name = segment.get("file")
                if not isinstance(name, str) or not _ENTRY_FILE_RE.fullmatch(name):
                    continue
                seg_path = seg_dir / name
                if not seg_path.is_file():
                    continue
                try:
                    seg_lines = seg_path.read_text(encoding="utf-8").splitlines()
                except OSError as exc:
                    raise CheckpointError(
                        f"failed to read witness pin bundle binding ({name}): {exc}"
                    ) from exc
                for line in reversed(seg_lines):
                    if not line.strip():
                        continue
                    binding = _binding_from_text(line, name)
                    if binding is not None:
                        return binding
    return None


def _evaluate_witness_pin_bundle_binding(
    meta: dict[str, Any], witnessed: dict[str, Any] | None
) -> str | None:
    """将当前钉扎清单序号与见证记录已绑定的高水位比对，拒绝回滚或同序号分叉。"""
    if witnessed is None:
        return None
    bundle_seq = int(meta["bundle_seq"])
    bound_seq = int(witnessed["bundle_seq"])
    if bundle_seq < bound_seq:
        raise CheckpointError(
            "pin bundle replay detected: bundle_seq "
            f"{bundle_seq} is lower than witnessed {bound_seq}"
        )
    if bundle_seq == bound_seq and meta["bundle_sha256"] != witnessed["bundle_sha256"]:
        raise CheckpointError(
            "pin bundle sequence divergence detected at bundle_seq "
            f"{bundle_seq} against witnessed binding"
        )
    return "matched" if bundle_seq == bound_seq else "advanced"


def _persist_signer_pin_state(
    path: str | os.PathLike[str],
    meta: dict[str, Any],
    status: str,
) -> None:
    """成功采集后原子推进本地钉扎清单防重放状态；unchanged 不重写。"""
    if status == "unchanged":
        return
    target = Path(path)
    state = {
        "state_version": SIGNER_PIN_STATE_VERSION,
        "bundle_seq": int(meta["bundle_seq"]),
        "bundle_sha256": str(meta["bundle_sha256"]),
        "policy_id": str(meta["policy_id"]),
        "signer_key_id": str(meta["signer_key_id"]),
        "not_before": str(meta["not_before"]),
        "expires_at": str(meta["expires_at"]),
        "updated_at": datetime.now(timezone.utc)
        .isoformat()
        .replace("+00:00", "Z"),
    }
    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(
            f".{target.name}.{secrets.token_hex(6)}.tmp"
        )
        tmp_path.write_text(
            json.dumps(state, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise CheckpointError(
            f"failed to persist pin bundle state: {exc}"
        ) from exc


def _signer_pin_state_lock_path(path: str | os.PathLike[str]) -> Path:
    """返回与防重放状态文件同目录的持久化跨越进程锁文件路径。"""
    return Path(f"{Path(path)}.lock")


def _build_signer_audit_preflight_record(
    summary: dict[str, Any],
) -> dict[str, Any]:
    """构造带规范摘要的启动期绑定预检记录文档。"""
    if not isinstance(summary, dict):
        raise CheckpointError(
            "signer audit binding preflight summary must be a JSON object"
        )
    return {
        "record_version": SIGNER_AUDIT_PREFLIGHT_RECORD_VERSION,
        "record_type": SIGNER_AUDIT_PREFLIGHT_RECORD_TYPE,
        "summary": summary,
        "summary_sha256": _sha256_hex(
            _canonical_json(summary).encode("utf-8")
        ),
    }


def _persist_signer_audit_preflight_record(
    path: str | os.PathLike[str],
    summary: dict[str, Any],
) -> tuple[dict[str, Any], str]:
    """采集成功后原子写出预检记录；返回 (记录文档, 记录规范摘要)。"""
    record = _build_signer_audit_preflight_record(summary)
    record_sha256 = _sha256_hex(
        _canonical_json(record).encode("utf-8")
    )
    target = Path(path)
    tmp_path: Path | None = None
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = target.with_name(
            f".{target.name}.{secrets.token_hex(6)}.tmp"
        )
        tmp_path.write_text(
            json.dumps(record, ensure_ascii=False, indent=2, sort_keys=True)
            + "\n",
            encoding="utf-8",
        )
        os.replace(tmp_path, target)
    except OSError as exc:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise CheckpointError(
            f"failed to persist signer audit binding preflight record: {exc}"
        ) from exc
    return record, record_sha256


def _lock_fd_nonblocking(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)


def _unlock_fd(fd: int) -> None:
    if os.name == "nt":
        import msvcrt

        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        import fcntl

        fcntl.flock(fd, fcntl.LOCK_UN)


def _acquire_signer_pin_state_lock(
    path: str | os.PathLike[str],
    *,
    timeout: float = SIGNER_PIN_STATE_LOCK_TIMEOUT,
) -> dict[str, Any]:
    """独占锁定防重放状态文件，等待超时抛 CheckpointError；锁文件保留以保持互斥。"""
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(float(timeout))
        or float(timeout) < 0
    ):
        raise CheckpointError(
            "pin bundle state lock timeout must be a non-negative finite number"
        )
    lock_timeout = float(timeout)
    lock_path = _signer_pin_state_lock_path(path)
    fd: int | None = None
    start = time.monotonic()
    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(
            str(lock_path),
            os.O_RDWR | os.O_CREAT | getattr(os, "O_BINARY", 0),
            0o600,
        )
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"0\n")
            os.fsync(fd)
    except OSError as exc:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        raise CheckpointError(
            f"failed to acquire pin bundle state lock: {exc}"
        ) from exc
    deadline = start + lock_timeout
    while True:
        try:
            _lock_fd_nonblocking(fd)
            break
        except OSError as exc:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                raise CheckpointError(
                    "timed out waiting for pin bundle state lock after "
                    f"{lock_timeout:g}s"
                ) from exc
            time.sleep(min(0.05, remaining))
    wait_ms = int((time.monotonic() - start) * 1000)
    return {
        "path": lock_path,
        "fd": fd,
        "wait_ms": wait_ms,
    }


def _release_signer_pin_state_lock(handle: dict[str, Any] | None) -> None:
    """释放防重放状态文件锁；锁文件不删除，避免重建文件造成等待者互斥失效。"""
    if not handle:
        return
    fd = handle.get("fd")
    if fd is None:
        return
    handle["fd"] = None
    try:
        _unlock_fd(int(fd))
    except OSError:
        pass
    finally:
        try:
            os.close(int(fd))
        except OSError:
            pass


def _merge_signer_pin_lists(
    base: list[str] | tuple[str, ...],
    extra: list[str] | tuple[str, ...],
) -> list[str]:
    """合并签名清单钉扎与命令行显式钉扎，保留顺序并去重。"""
    merged: list[str] = []
    for value in list(base or ()) + list(extra or ()):
        if value not in merged:
            merged.append(value)
    return merged


def _evaluate_signer_key_pins(
    witness_signer: dict[str, Any] | None,
    manifest_signer: dict[str, Any] | None,
    anchor_signer: dict[str, Any] | None,
    *,
    anchor_role_active: bool,
    witness_pins: list[str] | tuple[str, ...],
    manifest_pins: list[str] | tuple[str, ...],
    anchor_pins: list[str] | tuple[str, ...],
    policy: str,
) -> tuple[list[str], dict[str, bool]]:
    """按角色校验活动签名器公钥是否命中钉扎列表，返回错误与匹配状态。"""
    resolved_policy = _normalize_key_pin_policy(policy)
    errors: list[str] = []
    status: dict[str, bool] = {}

    def _mismatch(role: str, signer: dict[str, Any]) -> None:
        errors.append(
            f"{role} signer public key does not match pinned key "
            f"({signer.get('key_id')})"
        )

    if witness_signer is None:
        if resolved_policy == "pinned":
            if not witness_pins:
                errors.append(
                    "--witness-key-pin-policy pinned requires "
                    "--witness-signer-public-key"
                )
            else:
                errors.append(
                    "--witness-key-pin-policy pinned requires a witness signer"
                )
        return errors, status

    if witness_pins:
        if witness_signer.get("public_key") not in witness_pins:
            _mismatch("witness", witness_signer)
        else:
            status["witness"] = True
    else:
        status["witness"] = False
        if resolved_policy == "pinned":
            errors.append(
                "--witness-key-pin-policy pinned requires --witness-signer-public-key"
            )

    manifest_shared = (
        manifest_signer is None
        or manifest_signer.get("public_key") == witness_signer.get("public_key")
    )
    if manifest_signer is not None and not manifest_pins and not manifest_shared:
        if resolved_policy == "pinned":
            errors.append(
                "--witness-key-pin-policy pinned requires "
                "--witness-manifest-signer-public-key"
            )
        status["manifest"] = False
    else:
        allowed_manifest_pins = manifest_pins or (
            witness_pins if manifest_shared else []
        )
        if allowed_manifest_pins:
            active_manifest = manifest_signer or witness_signer
            if active_manifest.get("public_key") not in allowed_manifest_pins:
                _mismatch("manifest", active_manifest)
            else:
                status["manifest"] = True
        else:
            status["manifest"] = False

    if anchor_role_active:
        active_anchor = anchor_signer or witness_signer
        anchor_shared = (
            anchor_signer is None
            or active_anchor.get("public_key") == witness_signer.get("public_key")
        )
        if anchor_signer is not None and not anchor_pins and not anchor_shared:
            if resolved_policy == "pinned":
                errors.append(
                    "--witness-key-pin-policy pinned requires "
                    "--witness-anchor-signer-public-key"
                )
            status["anchor"] = False
        else:
            allowed_anchor_pins = anchor_pins or (
                witness_pins if anchor_shared else []
            )
            if allowed_anchor_pins:
                if active_anchor.get("public_key") not in allowed_anchor_pins:
                    _mismatch("anchor", active_anchor)
                else:
                    status["anchor"] = True
            else:
                status["anchor"] = False
    return errors, status


def _signer_role_separation_errors(
    witness_signer: dict[str, Any] | None,
    manifest_signer: dict[str, Any] | None,
    anchor_signer: dict[str, Any] | None,
) -> list[str]:
    """检查写入方三类角色签名私钥 key_id 是否发生复用。"""
    witness_id = (witness_signer or {}).get("key_id")
    manifest_id = (manifest_signer or {}).get("key_id")
    anchor_id = (anchor_signer or {}).get("key_id")
    errors: list[str] = []
    if witness_id and manifest_id and witness_id == manifest_id:
        errors.append(
            f"witness and manifest signing keys must be distinct ({witness_id})"
        )
    if witness_id and anchor_id and witness_id == anchor_id:
        errors.append(
            f"witness and anchor signing keys must be distinct ({anchor_id})"
        )
    if manifest_id and anchor_id and manifest_id == anchor_id:
        errors.append(
            f"manifest and anchor signing keys must be distinct ({anchor_id})"
        )
    return errors


def _archive_role_separation_errors(
    witness_key_id: str | None,
    manifest_key_id: str | None,
    anchor_key_ids: list[str] | tuple[str, ...],
    *,
    manifest_present: bool,
) -> list[str]:
    """检查已验签归档中三类对象实际签名密钥 key_id 是否两两不同。"""
    errors: list[str] = []
    if manifest_present and witness_key_id and not manifest_key_id:
        errors.append("manifest signing key id missing")
    if (
        witness_key_id
        and manifest_key_id
        and witness_key_id == manifest_key_id
    ):
        errors.append(
            f"manifest signing key matches witness signing key ({manifest_key_id})"
        )
    unique_anchor_ids = sorted({item for item in anchor_key_ids if item})
    for anchor_key_id in unique_anchor_ids:
        if witness_key_id and anchor_key_id == witness_key_id:
            errors.append(
                f"anchor signing key matches witness signing key ({anchor_key_id})"
            )
        if manifest_key_id and anchor_key_id == manifest_key_id:
            errors.append(
                f"anchor signing key matches manifest signing key ({anchor_key_id})"
            )
    return errors


def _witness_pin_bundle_fields(meta: dict[str, Any]) -> dict[str, Any]:
    """把已验签钉扎清单元数据映射为 witness 记录中待签名的绑定字段。"""
    return {
        "signer_pin_bundle_version": int(meta["bundle_version"]),
        "signer_pin_bundle_seq": int(meta["bundle_seq"]),
        "signer_pin_bundle_sha256": str(meta["bundle_sha256"]),
        "signer_pin_bundle_policy_id": str(meta["policy_id"]),
        "signer_pin_bundle_signer_key_id": str(meta["signer_key_id"]),
    }


def _witness_pin_bundle_from_doc(doc: Any) -> dict[str, Any] | None:
    """解析 witness 中可选的钉扎清单绑定字段；部分出现或格式错误即拒绝。"""
    if not isinstance(doc, dict):
        return None
    present = [field for field in WITNESS_PIN_BUNDLE_FIELDS if field in doc]
    if not present:
        return None
    missing = [field for field in WITNESS_PIN_BUNDLE_FIELDS if field not in doc]
    if missing:
        raise CheckpointError(f"witness {missing[0]} missing")
    if doc.get("signer_pin_bundle_version") != SIGNER_PIN_BUNDLE_VERSION:
        raise CheckpointError(
            "unsupported witness signer_pin_bundle_version: "
            f"{doc.get('signer_pin_bundle_version')!r}"
        )
    raw_seq = doc.get("signer_pin_bundle_seq")
    if not _is_int(raw_seq) or int(raw_seq) < 0:
        raise CheckpointError(
            "witness signer_pin_bundle_seq must be a non-negative integer"
        )
    bundle_sha256 = doc.get("signer_pin_bundle_sha256")
    if not _is_hex64(bundle_sha256):
        raise CheckpointError(
            "witness signer_pin_bundle_sha256 must be 64 lowercase hex characters"
        )
    policy_id = doc.get("signer_pin_bundle_policy_id")
    if not isinstance(policy_id, str) or not policy_id.strip():
        raise CheckpointError("witness signer_pin_bundle_policy_id missing")
    signer_key_id = doc.get("signer_pin_bundle_signer_key_id")
    if (
        not isinstance(signer_key_id, str)
        or not signer_key_id.strip()
        or not _KEY_ID_RE.fullmatch(signer_key_id)
    ):
        raise CheckpointError("witness signer_pin_bundle_signer_key_id malformed")
    return {
        "bundle_version": int(doc["signer_pin_bundle_version"]),
        "bundle_seq": int(raw_seq),
        "bundle_sha256": bundle_sha256,
        "policy_id": policy_id.strip(),
        "signer_key_id": signer_key_id,
    }


def _validate_witness_structure(doc: Any) -> dict[str, Any]:
    if not isinstance(doc, dict):
        raise CheckpointError("witness attestation malformed")
    version = doc.get("witness_version")
    if version not in (WITNESS_LEGACY_VERSION, WITNESS_VERSION):
        raise CheckpointError(f"unsupported witness_version: {version!r}")
    _parse_utc_timestamp(doc.get("witnessed_at"), "witness witnessed_at")
    _parse_utc_timestamp(doc.get("saved_at"), "witness saved_at")
    key_id = doc.get("witness_key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise CheckpointError("witness_key_id malformed")
    public_key = doc.get("witness_public_key")
    if not isinstance(public_key, str) or not public_key.strip():
        raise CheckpointError("witness_public_key malformed")
    if not _is_int(doc.get("archive_version")) or int(doc["archive_version"]) < 1:
        raise CheckpointError("witness archive_version malformed")
    if not _is_seq(doc.get("archive_seq")):
        raise CheckpointError("witness archive_seq malformed")
    file_name = doc.get("file")
    if not isinstance(file_name, str) or not _ENTRY_FILE_RE.fullmatch(file_name):
        raise CheckpointError("witness file malformed")
    for field in ("sha256", "prev_hash", "entry_hash"):
        if not _is_hex64(doc.get(field)):
            raise CheckpointError(f"witness {field} malformed")
    if not isinstance(doc.get("signature"), str) or not doc["signature"]:
        raise CheckpointError("witness signature missing")
    pin_bundle = _witness_pin_bundle_from_doc(doc)
    audit_prefix = _witness_signer_call_audit_from_doc(doc, "witness")
    meta: dict[str, Any] = {
        "witness_version": int(version),
        "witnessed_at": doc["witnessed_at"],
        "witness_key_id": key_id,
        "witness_public_key": public_key,
        "archive_version": int(doc["archive_version"]),
        "archive_seq": int(doc["archive_seq"]),
        "file": file_name,
        "sha256": doc["sha256"],
        "prev_hash": doc["prev_hash"],
        "entry_hash": doc["entry_hash"],
        "saved_at": doc["saved_at"],
    }
    if pin_bundle is not None:
        meta["signer_pin_bundle"] = pin_bundle
    if audit_prefix is not None:
        meta["signer_call_audit_prefix"] = audit_prefix
    if version == WITNESS_VERSION:
        if not _is_seq(doc.get("witness_seq")):
            raise CheckpointError("witness witness_seq malformed")
        if not _is_hex64(doc.get("prev_witness_hash")):
            raise CheckpointError("witness prev_witness_hash malformed")
        meta["witness_seq"] = int(doc["witness_seq"])
        meta["prev_witness_hash"] = doc["prev_witness_hash"]
    return meta


def _witness_record_hash(doc: dict[str, Any]) -> str:
    """计算一份已签名 witness 记录的规范 JSON SHA-256，作为历史链哈希。"""
    return _sha256_hex(_canonical_json(doc).encode("utf-8"))


_WITNESS_ROW_FIELDS = (
    ("archive_version", "version"),
    ("archive_seq", "archive_seq"),
    ("file", "file"),
    ("sha256", "sha256"),
    ("prev_hash", "prev_hash"),
    ("entry_hash", "entry_hash"),
    ("saved_at", "saved_at"),
)


def _assert_witness_matches_row(doc: dict[str, Any], row: dict[str, Any]) -> None:
    mismatches = [
        witness_field
        for witness_field, row_field in _WITNESS_ROW_FIELDS
        if doc.get(witness_field) != row.get(row_field)
    ]
    if mismatches:
        raise CheckpointError(
            "witness attestation mismatch: " + ",".join(mismatches)
        )


def _build_witness_doc(
    row: dict[str, Any],
    signer: dict[str, Any],
    *,
    witnessed_at: str | None = None,
    witness_seq: int = 1,
    prev_witness_hash: str = GENESIS_HASH,
    signer_pin_bundle: dict[str, Any] | None = None,
    audit_prefix: dict[str, Any] | None = None,
) -> dict[str, Any]:
    timestamp = witnessed_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    _parse_utc_timestamp(timestamp, "witness witnessed_at")
    doc: dict[str, Any] = {
        "witness_version": WITNESS_VERSION,
        "witness_seq": witness_seq,
        "prev_witness_hash": prev_witness_hash,
        "witnessed_at": timestamp,
        "witness_key_id": signer["key_id"],
        "witness_public_key": signer["public_key"],
        "archive_version": row.get("version"),
        "archive_seq": row.get("archive_seq"),
        "file": row.get("file"),
        "sha256": row.get("sha256"),
        "prev_hash": row.get("prev_hash"),
        "entry_hash": row.get("entry_hash"),
        "saved_at": row.get("saved_at"),
    }
    if signer_pin_bundle is not None:
        doc.update(_witness_pin_bundle_fields(signer_pin_bundle))
    if audit_prefix is not None:
        doc.update(_witness_signer_call_audit_fields(audit_prefix))
    signature = signer["private_key"].sign(_canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return doc


def _serialize_witness(doc: dict[str, Any]) -> bytes:
    return (_canonical_json(doc) + "\n").encode("utf-8")


def _history_segment_filename(index: int) -> str:
    return f"segment_{index:08d}.jsonl"


def _history_segment_bytes(records: list[dict[str, Any]]) -> bytes:
    return b"".join(_serialize_witness(record) for record in records)


def _build_history_segment(
    index: int, records: list[dict[str, Any]]
) -> tuple[dict[str, Any], bytes]:
    """构建只读历史段元数据与规范 JSONL 字节；段内记录必须连续且为 v2。"""
    if not records:
        raise CheckpointError("witness history segment cannot be empty")
    first_seq = records[0].get("witness_seq")
    last_seq = records[-1].get("witness_seq")
    if not _is_seq(first_seq) or not _is_seq(last_seq):
        raise CheckpointError("witness history segment records missing witness_seq")
    if last_seq - first_seq + 1 != len(records):
        raise CheckpointError("witness history segment records are not contiguous")
    data = _history_segment_bytes(records)
    meta = {
        "segment_index": index,
        "file": _history_segment_filename(index),
        "first_seq": int(first_seq),
        "last_seq": int(last_seq),
        "record_count": len(records),
        "first_hash": _witness_record_hash(records[0]),
        "last_hash": _witness_record_hash(records[-1]),
        "sha256": _sha256_hex(data),
    }
    return meta, data


def _validate_history_segment_manifest(doc: Any) -> dict[str, Any]:
    """校验见证历史分段清单结构、段边界连续性与段元数据自洽。"""
    if not isinstance(doc, dict):
        raise CheckpointError("witness history manifest malformed")
    if doc.get("manifest_version") != WITNESS_HISTORY_MANIFEST_VERSION:
        raise CheckpointError(
            f"unsupported witness history manifest_version: {doc.get('manifest_version')!r}"
        )
    _parse_utc_timestamp(doc.get("updated_at"), "witness history manifest updated_at")
    for field in ("segment_count", "sealed_count", "last_seq"):
        if not _is_seq(doc.get(field)):
            raise CheckpointError(f"witness history manifest {field} malformed")
    if not _is_hex64(doc.get("last_hash")):
        raise CheckpointError("witness history manifest last_hash malformed")
    segments = doc.get("segments")
    if not isinstance(segments, list):
        raise CheckpointError("witness history manifest segments malformed")
    if doc["segment_count"] != len(segments):
        raise CheckpointError(
            "witness history manifest segment_count does not match segments"
        )
    if doc["last_seq"] != doc["sealed_count"]:
        raise CheckpointError("witness history manifest sealed_count/last_seq mismatch")
    normalized_segments: list[dict[str, Any]] = []
    expected_first = 1
    expected_sealed = 0
    for expected_index, seg in enumerate(segments, start=1):
        if not isinstance(seg, dict):
            raise CheckpointError(
                f"witness history manifest segment {expected_index} malformed"
            )
        if seg.get("segment_index") != expected_index:
            raise CheckpointError(
                f"witness history manifest segment index {seg.get('segment_index')!r} != {expected_index}"
            )
        expected_file = _history_segment_filename(expected_index)
        if seg.get("file") != expected_file:
            raise CheckpointError(
                f"witness history manifest segment {expected_index} file malformed"
            )
        for field in ("first_seq", "last_seq", "record_count"):
            if not _is_seq(seg.get(field)):
                raise CheckpointError(
                    f"witness history manifest segment {expected_index} {field} malformed"
                )
        first_seq = int(seg["first_seq"])
        last_seq = int(seg["last_seq"])
        record_count = int(seg["record_count"])
        if first_seq != expected_first or last_seq - first_seq + 1 != record_count:
            raise CheckpointError(
                f"witness history manifest segment {expected_index} boundary malformed"
            )
        for field in ("first_hash", "last_hash", "sha256"):
            if not _is_hex64(seg.get(field)):
                raise CheckpointError(
                    f"witness history manifest segment {expected_index} {field} malformed"
                )
        normalized_segments.append(
            {
                "segment_index": expected_index,
                "file": expected_file,
                "first_seq": first_seq,
                "last_seq": last_seq,
                "record_count": record_count,
                "first_hash": seg["first_hash"],
                "last_hash": seg["last_hash"],
                "sha256": seg["sha256"],
            }
        )
        expected_first = last_seq + 1
        expected_sealed += record_count
    if expected_sealed != int(doc["sealed_count"]):
        raise CheckpointError(
            "witness history manifest sealed_count does not match segment records"
        )
    if not normalized_segments or normalized_segments[-1]["last_hash"] != doc["last_hash"]:
        raise CheckpointError("witness history manifest last_hash does not match segments")
    return {
        "manifest_version": WITNESS_HISTORY_MANIFEST_VERSION,
        "updated_at": doc["updated_at"],
        "segment_count": len(normalized_segments),
        "sealed_count": int(doc["sealed_count"]),
        "last_seq": int(doc["last_seq"]),
        "last_hash": doc["last_hash"],
        "segments": normalized_segments,
    }


def _validate_history_manifest_signature(doc: Any) -> dict[str, Any]:
    """校验见证历史分段清单侧车签名的结构字段。"""
    if not isinstance(doc, dict):
        raise CheckpointError("witness history manifest signature malformed")
    if doc.get("manifest_sig_version") != WITNESS_HISTORY_MANIFEST_SIG_VERSION:
        raise CheckpointError(
            "unsupported witness history manifest_sig_version: "
            f"{doc.get('manifest_sig_version')!r}"
        )
    if not _is_hex64(doc.get("manifest_sha256")):
        raise CheckpointError(
            "witness history manifest signature manifest_sha256 malformed"
        )
    _parse_utc_timestamp(doc.get("signed_at"), "witness history manifest signature signed_at")
    key_id = doc.get("witness_key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise CheckpointError("witness history manifest signature witness_key_id malformed")
    public_key = doc.get("witness_public_key")
    if not isinstance(public_key, str) or not public_key.strip():
        raise CheckpointError(
            "witness history manifest signature witness_public_key malformed"
        )
    if not isinstance(doc.get("signature"), str) or not doc["signature"]:
        raise CheckpointError("witness history manifest signature missing")
    return {
        "manifest_sig_version": WITNESS_HISTORY_MANIFEST_SIG_VERSION,
        "manifest_sha256": doc["manifest_sha256"],
        "signed_at": doc["signed_at"],
        "witness_key_id": key_id,
        "witness_public_key": public_key,
        "signature": doc["signature"],
    }


def _build_history_manifest_signature(
    manifest_data: bytes,
    signer: dict[str, Any],
    timestamp: str,
) -> tuple[dict[str, Any], bytes]:
    """为分段清单原始字节生成独立的 Ed25519 侧车签名。"""
    doc: dict[str, Any] = {
        "manifest_sig_version": WITNESS_HISTORY_MANIFEST_SIG_VERSION,
        "manifest_sha256": _sha256_hex(manifest_data),
        "signed_at": timestamp,
        "witness_key_id": signer["key_id"],
        "witness_public_key": signer["public_key"],
    }
    signature = signer["private_key"].sign(_canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return doc, (_canonical_json(doc) + "\n").encode("utf-8")


def _verify_history_manifest_signature(
    sig_doc: Any,
    manifest_data: bytes,
    *,
    public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """校验见证历史清单侧车签名的字节摘要、信任公钥、吊销状态与 Ed25519 签名。"""
    meta = _validate_history_manifest_signature(sig_doc)
    if meta["witness_key_id"] in [
        item for item in revoked_key_ids if isinstance(item, str) and item
    ]:
        raise CheckpointError("witness history manifest signing key revoked")
    if not public_keys:
        raise CheckpointError("witness history manifest signing key unavailable")
    vab = _vab()
    trusted_keys: list[tuple[Any, str]] = []
    for raw_key in public_keys:
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise CheckpointError("invalid witness public key: empty key")
        try:
            loaded = vab._load_ed25519_public_key(raw_key)
            loaded_b64 = vab._raw_public_key_b64(loaded)
        except Exception as exc:
            raise CheckpointError(f"invalid witness public key: {exc}") from exc
        if all(loaded_b64 != key_b64 for _, key_b64 in trusted_keys):
            trusted_keys.append((loaded, loaded_b64))
    matched_key = next(
        (loaded for loaded, key_b64 in trusted_keys if meta["witness_public_key"] == key_b64),
        None,
    )
    if matched_key is None:
        raise CheckpointError("witness history manifest signing key mismatch")
    if not vab._verify_ed25519_manifest(sig_doc, sig_doc.get("signature"), matched_key):
        raise CheckpointError("witness history manifest signature invalid")
    if not hmac.compare_digest(_sha256_hex(manifest_data), meta["manifest_sha256"]):
        raise CheckpointError("witness history manifest sha256 mismatch")
    return {
        "valid": True,
        "reason": "ok",
        "manifest_sig_version": meta["manifest_sig_version"],
        "manifest_sha256": meta["manifest_sha256"],
        "signed_at": meta["signed_at"],
        "witness_key_id": meta["witness_key_id"],
        "witness_public_key": meta["witness_public_key"],
        "signature_valid": True,
    }


def verify_witness_document(
    doc: Any,
    *,
    public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
    expected_row: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """校验采集器见证头结构、独立 Ed25519 签名、吊销状态与归档头绑定。"""
    meta = _validate_witness_structure(doc)
    revoked = [item for item in revoked_key_ids if isinstance(item, str) and item]
    if meta["witness_key_id"] in revoked:
        raise CheckpointError("witness signing key revoked")
    if not public_keys:
        raise CheckpointError("witness signing key unavailable")
    vab = _vab()
    trusted_keys: list[tuple[Any, str]] = []
    for raw_key in public_keys:
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise CheckpointError("invalid witness public key: empty key")
        try:
            loaded = vab._load_ed25519_public_key(raw_key)
            loaded_b64 = vab._raw_public_key_b64(loaded)
        except Exception as exc:
            raise CheckpointError(f"invalid witness public key: {exc}") from exc
        if all(loaded_b64 != key_b64 for _, key_b64 in trusted_keys):
            trusted_keys.append((loaded, loaded_b64))
    matched_key: Any | None = None
    for loaded, loaded_b64 in trusted_keys:
        if meta["witness_public_key"] == loaded_b64:
            matched_key = loaded
            break
    if matched_key is None:
        raise CheckpointError("witness signing key mismatch")
    if not vab._verify_ed25519_manifest(doc, doc.get("signature"), matched_key):
        raise CheckpointError("witness signature invalid")
    if expected_row is not None:
        _assert_witness_matches_row(doc, expected_row)
    return {
        "valid": True,
        "reason": "ok",
        **meta,
        "signature_valid": True,
    }


def _validate_witness_anchor_structure(doc: Any) -> dict[str, Any]:
    """校验外部见证历史锚点结构（锚点保存历史链下界与对应 witness 哈希）。"""
    if not isinstance(doc, dict):
        raise CheckpointError("witness anchor malformed")
    if doc.get("anchor_version") != ANCHOR_VERSION:
        raise CheckpointError(
            f"unsupported anchor_version: {doc.get('anchor_version')!r}"
        )
    _parse_utc_timestamp(doc.get("updated_at"), "witness anchor updated_at")
    if not _is_seq(doc.get("witness_seq")):
        raise CheckpointError("witness anchor witness_seq malformed")
    if not _is_hex64(doc.get("witness_hash")):
        raise CheckpointError("witness anchor witness_hash malformed")
    if not _is_seq(doc.get("archive_seq")):
        raise CheckpointError("witness anchor archive_seq malformed")
    if not _is_hex64(doc.get("entry_hash")):
        raise CheckpointError("witness anchor entry_hash malformed")
    audit_prefix = _witness_signer_call_audit_from_doc(doc, "witness anchor")
    meta: dict[str, Any] = {
        "anchor_version": ANCHOR_VERSION,
        "updated_at": doc["updated_at"],
        "witness_seq": int(doc["witness_seq"]),
        "witness_hash": doc["witness_hash"],
        "archive_seq": int(doc["archive_seq"]),
        "entry_hash": doc["entry_hash"],
    }
    if audit_prefix is not None:
        meta["signer_call_audit_prefix"] = audit_prefix
    return meta


def _anchor_signature_fields_present(doc: Any) -> list[str]:
    if not isinstance(doc, dict):
        return []
    return [field for field in _ANCHOR_SIGNATURE_FIELDS if field in doc]


def _validate_witness_anchor_signature_structure(doc: Any) -> dict[str, Any]:
    """校验外部见证锚点嵌入签名的结构字段。"""
    if not isinstance(doc, dict):
        raise CheckpointError("witness anchor malformed")
    if any(field not in doc for field in _ANCHOR_SIGNATURE_FIELDS):
        raise CheckpointError("witness anchor signature malformed")
    if doc.get("anchor_signature_version") != ANCHOR_SIGNATURE_VERSION:
        raise CheckpointError(
            "unsupported anchor_signature_version: "
            f"{doc.get('anchor_signature_version')!r}"
        )
    _parse_utc_timestamp(doc.get("signed_at"), "witness anchor signature signed_at")
    key_id = doc.get("witness_key_id")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise CheckpointError("witness anchor signature witness_key_id malformed")
    public_key = doc.get("witness_public_key")
    if not isinstance(public_key, str) or not public_key.strip():
        raise CheckpointError("witness anchor signature witness_public_key malformed")
    if not isinstance(doc.get("signature"), str) or not doc["signature"]:
        raise CheckpointError("witness anchor signature missing")
    return {
        "anchor_signature_version": ANCHOR_SIGNATURE_VERSION,
        "signed_at": doc["signed_at"],
        "witness_key_id": key_id,
        "witness_public_key": public_key,
        "signature": doc["signature"],
    }


def _build_signed_witness_anchor(
    base_anchor: dict[str, Any],
    signer: dict[str, Any],
    timestamp: str,
) -> dict[str, Any]:
    """为外部见证锚点嵌入 Ed25519 签名（覆盖除 signature 外全部字段）。"""
    doc = dict(base_anchor)
    doc["anchor_signature_version"] = ANCHOR_SIGNATURE_VERSION
    doc["signed_at"] = timestamp
    doc["witness_key_id"] = signer["key_id"]
    doc["witness_public_key"] = signer["public_key"]
    signature = signer["private_key"].sign(_canonical_json(doc).encode("utf-8"))
    doc["signature"] = base64.b64encode(signature).decode("ascii")
    return doc


def _verify_witness_anchor_signature(
    anchor: Any,
    *,
    public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any]:
    """校验外部见证锚点嵌入签名、信任公钥与吊销状态。"""
    present = _anchor_signature_fields_present(anchor)
    if not present:
        raise CheckpointError("witness anchor signature missing")
    if len(present) != len(_ANCHOR_SIGNATURE_FIELDS):
        raise CheckpointError("witness anchor signature malformed")
    meta = _validate_witness_anchor_signature_structure(anchor)
    if meta["witness_key_id"] in [
        item for item in revoked_key_ids if isinstance(item, str) and item
    ]:
        raise CheckpointError("witness anchor signing key revoked")
    if not public_keys:
        raise CheckpointError("witness anchor signing key unavailable")
    vab = _vab()
    trusted_keys: list[tuple[Any, str]] = []
    for raw_key in public_keys:
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise CheckpointError("invalid witness public key: empty key")
        try:
            loaded = vab._load_ed25519_public_key(raw_key)
            loaded_b64 = vab._raw_public_key_b64(loaded)
        except Exception as exc:
            raise CheckpointError(f"invalid witness public key: {exc}") from exc
        if all(loaded_b64 != key_b64 for _, key_b64 in trusted_keys):
            trusted_keys.append((loaded, loaded_b64))
    matched_key = next(
        (loaded for loaded, key_b64 in trusted_keys if meta["witness_public_key"] == key_b64),
        None,
    )
    if matched_key is None:
        raise CheckpointError("witness anchor signing key mismatch")
    if not vab._verify_ed25519_manifest(anchor, anchor.get("signature"), matched_key):
        raise CheckpointError("witness anchor signature invalid")
    anchor_meta = _validate_witness_anchor_structure(anchor)
    if anchor_meta["updated_at"] != meta["signed_at"]:
        raise CheckpointError("witness anchor signature signed_at mismatch")
    return {
        "signature_verified": True,
        "anchor_signature_version": meta["anchor_signature_version"],
        "signed_at": meta["signed_at"],
        "witness_key_id": meta["witness_key_id"],
        "witness_public_key": meta["witness_public_key"],
    }


def _verify_witness_anchor(
    anchor: Any,
    history_records: list[dict[str, Any]],
) -> dict[str, Any]:
    """用外部锚点检查见证历史未被回滚/截断；锚点只需是历史中的下界。"""
    meta = _validate_witness_anchor_structure(anchor)
    anchor_seq = meta["witness_seq"]
    if not history_records:
        raise CheckpointError(
            f"witness history rollback detected: history missing, anchor seq {anchor_seq}"
        )
    if len(history_records) < anchor_seq:
        raise CheckpointError(
            f"witness history rollback detected: history seq {len(history_records)} < anchor seq {anchor_seq}"
        )
    record = history_records[anchor_seq - 1]
    record_hash = _witness_record_hash(record)
    if not hmac.compare_digest(record_hash, meta["witness_hash"]):
        raise CheckpointError(
            f"witness history diverged from anchor at seq {anchor_seq}: witness_hash mismatch"
        )
    if (
        record.get("archive_seq") != meta["archive_seq"]
        or record.get("entry_hash") != meta["entry_hash"]
    ):
        raise CheckpointError(
            f"witness history diverged from anchor at seq {anchor_seq}: archive binding mismatch"
        )
    anchor_ts = _parse_utc_timestamp(meta["updated_at"], "witness anchor updated_at")
    record_ts = _parse_utc_timestamp(
        record.get("witnessed_at"), "witness history witnessed_at"
    )
    if anchor_ts != record_ts:
        raise CheckpointError(
            f"witness anchor timestamp mismatch at seq {anchor_seq}: "
            "anchor updated_at does not match witness record witnessed_at"
        )
    return {
        "valid": True,
        "anchor_version": meta["anchor_version"],
        "witness_seq": anchor_seq,
        "witness_hash": meta["witness_hash"],
        "archive_seq": meta["archive_seq"],
        "entry_hash": meta["entry_hash"],
        "signer_call_audit_prefix": meta.get("signer_call_audit_prefix"),
    }


def _witness_anchor_state(anchor: Any) -> tuple[int, str, int, str]:
    """提取锚点用于跨文件一致性比较的状态元组。"""
    meta = _validate_witness_anchor_structure(anchor)
    return (
        meta["witness_seq"],
        meta["witness_hash"],
        meta["archive_seq"],
        meta["entry_hash"],
    )


def _witness_anchor_divergence(
    anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    path_labels: list[str] | tuple[str, ...] = (),
) -> tuple[bool, str | None]:
    """检查多个外部锚点是否指向同一见证历史状态；返回 (consistent, error)。"""
    if not anchors:
        return True, None
    states: list[tuple[int, str, int, str]] = []
    for anchor in anchors:
        try:
            states.append(_witness_anchor_state(anchor))
        except CheckpointError:
            return False, None
    first = states[0]
    first_label = path_labels[0] if len(path_labels) == len(anchors) else "anchor 1"
    for index, state in enumerate(states[1:], start=2):
        if state != first:
            label = path_labels[index - 1] if len(path_labels) == len(anchors) else f"anchor {index}"
            return False, (
                f"witness anchors diverge: {first_label} witness_seq {first[0]}/"
                f"witness_hash {first[1][:12]} != {label} witness_seq {state[0]}/"
                f"witness_hash {state[1][:12]}"
            )
    return True, None


def _assert_witness_anchors_consistent(
    anchors: list[tuple[Path, dict[str, Any]]],
) -> None:
    """写入前拒绝状态不一致的多个外部锚点，避免掩盖单锚点回滚或分叉。"""
    if len(anchors) < 2:
        return
    paths = [str(path) for path, _ in anchors]
    docs = [doc for _, doc in anchors]
    consistent, error = _witness_anchor_divergence(docs, path_labels=paths)
    if not consistent:
        raise CheckpointError(error or "witness anchors diverge")


def _load_witness_anchor_file(path: str | os.PathLike[str]) -> dict[str, Any]:
    try:
        raw = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise CollectorError(f"failed to load witness anchor: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CollectorError(f"failed to parse witness anchor: {exc}") from exc
    try:
        _validate_witness_anchor_structure(doc)
    except CheckpointError as exc:
        raise CollectorError(f"invalid witness anchor: {exc}") from exc
    return doc


def _validate_checkpoint_structure(doc: Any) -> dict[str, Any]:
    """校验检查点结构与内部字段一致性，返回从 doc 提取的规范化元数据。"""
    if not isinstance(doc, dict):
        raise CheckpointError("checkpoint malformed")
    if doc.get("checkpoint_version") != 1:
        raise CheckpointError(f"unsupported checkpoint_version: {doc.get('checkpoint_version')!r}")
    if not isinstance(doc.get("generated_at"), str) or not doc["generated_at"].strip():
        raise CheckpointError("checkpoint generated metadata malformed")
    if not isinstance(doc.get("generated_by"), str):
        raise CheckpointError("checkpoint generated metadata malformed")
    enabled = doc.get("enabled")
    if not isinstance(enabled, bool):
        raise CheckpointError("checkpoint enabled malformed")
    if enabled is not True:
        raise CheckpointError("checkpoint reports audit disabled")
    algorithm = doc.get("algorithm")
    if algorithm not in ("sha256", "hmac-sha256"):
        raise CheckpointError(f"unsupported checkpoint algorithm: {algorithm!r}")
    for field in ("checked_lines", "chained_entries", "legacy_entries", "invalid_entries"):
        value = doc.get(field)
        if not _is_int(value) or value < 0:
            raise CheckpointError(f"checkpoint {field} malformed")
    checked = int(doc["checked_lines"])
    chained = int(doc["chained_entries"])
    legacy = int(doc["legacy_entries"])
    invalid = int(doc["invalid_entries"])
    if checked < chained + legacy:
        raise CheckpointError("checkpoint checked_lines malformed")
    if invalid != 0:
        raise CheckpointError(f"checkpoint reports invalid_entries={invalid}")
    first_seq = doc.get("first_seq")
    last_seq = doc.get("last_seq")
    head_hash = doc.get("head_hash")
    if chained == 0:
        if first_seq is not None or last_seq is not None or head_hash is not None:
            raise CheckpointError("checkpoint chain fields malformed")
    else:
        if (
            not _is_seq(first_seq)
            or not _is_seq(last_seq)
            or int(last_seq) < int(first_seq)
            or not _is_hex64(head_hash)
        ):
            raise CheckpointError("checkpoint chain fields malformed")
    segment_count = doc.get("segment_count")
    if not _is_int(segment_count) or segment_count < 0:
        raise CheckpointError("checkpoint segment_count malformed")
    sig_alg = doc.get("signature_algorithm")
    if sig_alg not in ("ed25519", "hmac-sha256", "none"):
        raise CheckpointError(f"unsupported checkpoint signature_algorithm: {sig_alg!r}")
    key_id = doc.get("key_id")
    if key_id is not None and not isinstance(key_id, str):
        raise CheckpointError("checkpoint key_id malformed")
    return {
        "generated_at": doc["generated_at"],
        "generated_by": doc["generated_by"],
        "enabled": enabled,
        "algorithm": algorithm,
        "first_seq": first_seq,
        "last_seq": last_seq,
        "head_hash": head_hash,
        "checked_lines": checked,
        "chained_entries": chained,
        "legacy_entries": legacy,
        "invalid_entries": invalid,
        "segment_count": segment_count,
        "signature_algorithm": sig_alg,
        "key_id": key_id if isinstance(key_id, str) else None,
    }


def unwrap_checkpoint(payload: Any) -> Any:
    """接受 API 响应包装或原始检查点对象；其他形状原样返回交给结构校验拒绝。"""
    if isinstance(payload, dict) and "checkpoint_version" not in payload:
        data = payload.get("data")
        if isinstance(data, dict) and data.get("checkpoint_version") == 1:
            return data
    return payload


def _parse_revocation_list(revocation_list: Any, revocation_public_key: str) -> tuple[dict[str, Any], list[str]]:
    vab = _vab()
    if not revocation_public_key.strip():
        raise CheckpointError("revocation public key required to verify revocation list")
    if isinstance(revocation_list, str):
        try:
            doc = json.loads(revocation_list)
        except json.JSONDecodeError as exc:
            raise CheckpointError("revocation list is not valid JSON") from exc
    else:
        doc = revocation_list
    try:
        authority_key = vab._load_ed25519_public_key(revocation_public_key)
        parsed = vab._parse_signed_revocation_list(doc, authority_key)
    except Exception as exc:
        raise CheckpointError(f"invalid revocation list: {exc}") from exc
    if datetime.now(timezone.utc) > parsed["next_update_dt"]:
        raise CheckpointError(f"revocation list expired at {parsed['next_update']}")
    return parsed, list(parsed["revoked_key_ids"])


def verify_checkpoint_document(
    payload: Any,
    *,
    public_keys: list[str] | tuple[str, ...] = (),
    hmac_key: str = "",
    revoked_key_ids: list[str] | tuple[str, ...] = (),
    revocation_list: Any = None,
    revocation_public_key: str = "",
    allow_unsigned: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """校验检查点结构、签名与吊销状态，返回 (doc, verification_report)。

    默认要求签名（allow_unsigned=False 时拒绝 signature_algorithm=none）。
    任何失败抛出 CheckpointError，消息可直接作为拒绝原因。
    """
    doc = unwrap_checkpoint(payload)
    meta = _validate_checkpoint_structure(doc)
    vab = _vab()
    trusted_keys: list[tuple[Any, str]] = []
    for raw_key in public_keys:
        if not isinstance(raw_key, str) or not raw_key.strip():
            raise CheckpointError("invalid ed25519 public key: empty key")
        try:
            loaded = vab._load_ed25519_public_key(raw_key)
            loaded_b64 = vab._raw_public_key_b64(loaded)
        except Exception as exc:
            raise CheckpointError(f"invalid ed25519 public key: {exc}") from exc
        if all(loaded_b64 != key_b64 for _, key_b64 in trusted_keys):
            trusted_keys.append((loaded, loaded_b64))

    revoked_ids = [item for item in revoked_key_ids if isinstance(item, str) and item]
    crl_version: int | None = None
    if revocation_list is not None:
        parsed_crl, crl_revoked = _parse_revocation_list(revocation_list, revocation_public_key)
        crl_version = parsed_crl["version"]
        for key_id in crl_revoked:
            if key_id not in revoked_ids:
                revoked_ids.append(key_id)

    sig_alg = meta["signature_algorithm"]
    signature = doc.get("signature")
    signature_valid: bool | None
    if sig_alg == "ed25519":
        key_id = meta["key_id"]
        if isinstance(key_id, str) and key_id in revoked_ids:
            raise CheckpointError("checkpoint signing key revoked")
        if not trusted_keys:
            raise CheckpointError("checkpoint signing key unavailable")
        matched_key: Any | None = None
        checkpoint_public = doc.get("public_key")
        for loaded, loaded_b64 in trusted_keys:
            if checkpoint_public == loaded_b64:
                matched_key = loaded
                break
        if matched_key is None:
            raise CheckpointError("checkpoint signing key mismatch")
        if not vab._verify_ed25519_manifest(doc, signature, matched_key):
            raise CheckpointError("checkpoint signature invalid")
        signature_valid = True
    elif sig_alg == "hmac-sha256":
        if not hmac_key:
            raise CheckpointError("checkpoint HMAC key required")
        if not _is_hex64(signature):
            raise CheckpointError("checkpoint signature missing")
        expected = vab._compute_manifest_signature(doc, hmac_key)
        if not hmac.compare_digest(expected, str(signature)):
            raise CheckpointError("checkpoint signature invalid")
        signature_valid = True
    else:  # none
        if signature not in (None, ""):
            raise CheckpointError("unexpected signature for unsigned checkpoint")
        if not allow_unsigned:
            raise CheckpointError("checkpoint signature required")
        signature_valid = None

    report = {
        "valid": True,
        "reason": "ok",
        **meta,
        "signature_valid": signature_valid,
        "signature_required": not allow_unsigned,
        "revocation_list_version": crl_version,
        "revoked_key_count": len(revoked_ids),
    }
    return doc, report


def fetch_checkpoint(
    base_url: str,
    *,
    api_key: str = "",
    timeout: float = 15.0,
    insecure: bool = False,
) -> Any:
    """通过 HTTP(S) 获取检查点，支持 API 响应包装并转换为原始检查点对象。"""
    base = base_url.strip().rstrip("/")
    if not base.startswith(("http://", "https://")):
        raise CollectorError("--url must start with http:// or https://")
    if base.endswith("/api/v1/audit/checkpoint"):
        url = base
    else:
        url = base + "/api/v1/audit/checkpoint"
    headers = {
        "Accept": "application/json",
        "User-Agent": "FramePilot-Audit-Checkpoint-Collector/1.0",
    }
    if api_key:
        headers["X-API-Key"] = api_key
    request = urllib.request.Request(url, headers=headers, method="GET")
    context = None
    if insecure and url.startswith("https://"):
        context = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            status = getattr(response, "status", 200)
            body = response.read()
    except urllib.error.HTTPError as exc:
        detail = ""
        try:
            detail = exc.read(800).decode("utf-8", "replace").strip()
        except Exception:
            detail = ""
        suffix = f": {detail}" if detail else ""
        raise CollectorError(f"checkpoint request failed: HTTP {exc.code}{suffix}") from exc
    except urllib.error.URLError as exc:
        raise CollectorError(f"checkpoint request failed: {exc.reason}") from exc
    except OSError as exc:
        raise CollectorError(f"checkpoint request failed: {exc}") from exc
    if status != 200:
        raise CollectorError(f"checkpoint request failed: HTTP {status}")
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CollectorError(f"checkpoint response is not valid JSON: {exc}") from exc
    if isinstance(payload, dict) and "code" in payload and payload.get("code") not in (0, None):
        raise CollectorError(
            f"checkpoint API error code {payload.get('code')}: {payload.get('msg', '')}"
        )
    doc = unwrap_checkpoint(payload)
    if not isinstance(doc, dict):
        raise CollectorError("checkpoint response malformed")
    return doc


def _serialize_checkpoint(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode("utf-8")


def _fsync_dir(path: Path) -> None:
    try:
        fd = os.open(str(path), os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_name(f".{path.name}.tmp-{os.getpid()}-{secrets.token_hex(4)}")
    try:
        with temp.open("wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, path)
        _fsync_dir(path.parent)
    finally:
        try:
            if temp.exists():
                temp.unlink()
        except OSError:
            pass


def _seq_rank(value: Any) -> int:
    return 0 if value is None else int(value)


def _state_tuple(doc: dict[str, Any]) -> tuple[Any, ...]:
    return (
        doc.get("checked_lines"),
        doc.get("chained_entries"),
        doc.get("legacy_entries"),
        doc.get("segment_count"),
        doc.get("algorithm"),
    )


def _evaluate_transition(prev_doc: dict[str, Any], new_doc: dict[str, Any]) -> str | None:
    """对比归档中上一份检查点与本次检查点。

    返回 None 表示应追加新快照；返回 "unchanged" 表示链路状态相同无需追加；
    不合法（回滚、分叉、同 seq 漂移）抛出 CheckpointError。
    """
    prev_first = prev_doc.get("first_seq")
    new_first = new_doc.get("first_seq")
    if prev_first is not None:
        if new_first is None:
            raise CheckpointError("checkpoint rollback detected: first_seq missing")
        if new_first != prev_first:
            raise CheckpointError(
                f"checkpoint first_seq changed: {new_first!r} != {prev_first!r}"
            )
    prev_last = prev_doc.get("last_seq")
    new_last = new_doc.get("last_seq")
    prev_rank = _seq_rank(prev_last)
    new_rank = _seq_rank(new_last)
    if new_rank < prev_rank:
        raise CheckpointError(
            f"checkpoint rollback detected: seq {new_last if new_last is not None else 'none'} < {prev_last}"
        )
    if new_rank == prev_rank:
        if new_doc.get("head_hash") != prev_doc.get("head_hash"):
            raise CheckpointError(
                f"checkpoint equivocation detected: seq {new_last} has different head_hash"
            )
        if _state_tuple(new_doc) == _state_tuple(prev_doc):
            return "unchanged"
        raise CheckpointError(f"checkpoint chain state changed at same seq {new_last}")
    # 严格更新：必须向前推进链式记录且不回退 legacy 行
    if int(new_doc["checked_lines"]) <= int(prev_doc["checked_lines"]):
        raise CheckpointError("checkpoint checked_lines did not advance")
    if int(new_doc["chained_entries"]) <= int(prev_doc["chained_entries"]):
        raise CheckpointError("checkpoint chained_entries did not advance")
    if int(new_doc["legacy_entries"]) < int(prev_doc["legacy_entries"]):
        raise CheckpointError("checkpoint legacy_entries rollback detected")
    return None


_SUMMARY_FIELDS = (
    "first_seq",
    "last_seq",
    "head_hash",
    "checked_lines",
    "chained_entries",
    "legacy_entries",
    "segment_count",
    "algorithm",
    "signature_algorithm",
    "key_id",
)


def _parse_witness_history_lines(
    lines: list[str],
    *,
    label_prefix: str,
    expected_seq: int,
    expected_prev: str,
    prev_archive_seq: int,
    rows_by_seq: dict[Any, dict[str, Any]],
    errors: list[str],
) -> tuple[list[dict[str, Any]], int]:
    """解析一段 v2 见证历史行并检查序号/前序哈希/归档行绑定；错误写入 errors。"""
    records: list[dict[str, Any]] = []
    for line_no, line in enumerate(lines, start=1):
        prefix = f"{label_prefix} {line_no}"
        if not line.strip():
            errors.append(f"{prefix}: empty line")
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"{prefix}: invalid JSON ({exc})")
            continue
        try:
            meta = _validate_witness_structure(record)
            if meta["witness_version"] != WITNESS_VERSION:
                raise CheckpointError("witness history record must use witness_version=2")
        except CheckpointError as exc:
            errors.append(f"{prefix}: {exc}")
            continue
        if record.get("witness_seq") != expected_seq:
            errors.append(
                f"{prefix}: witness_seq {record.get('witness_seq')!r} != {expected_seq}"
            )
        if record.get("prev_witness_hash") != expected_prev:
            errors.append(
                f"{prefix}: prev_witness_hash does not match witness history chain"
            )
        archive_seq = int(record["archive_seq"])
        if archive_seq < prev_archive_seq:
            errors.append(
                f"{prefix}: archive_seq rollback detected: {archive_seq} < {prev_archive_seq}"
            )
        row = rows_by_seq.get(archive_seq)
        if row is None:
            errors.append(f"{prefix}: archive_seq {archive_seq} not found in archive")
        else:
            try:
                _assert_witness_matches_row(record, row)
            except CheckpointError as exc:
                errors.append(f"{prefix}: {exc}")
        records.append(record)
        prev_archive_seq = archive_seq
        expected_seq += 1
        expected_prev = _witness_record_hash(record)
    return records, prev_archive_seq


def _witness_pin_bundle_history_errors(
    records: list[dict[str, Any]],
) -> list[str]:
    """检查见证历史内钉扎清单绑定序号单调递增且同序号指纹不分叉。"""
    errors: list[str] = []
    accepted_seq: int | None = None
    accepted_sha: str | None = None
    for record in records:
        if not isinstance(record, dict):
            continue
        try:
            meta = _validate_witness_structure(record)
        except CheckpointError:
            continue
        binding = meta.get("signer_pin_bundle")
        if binding is None:
            continue
        seq = int(binding["bundle_seq"])
        sha = str(binding["bundle_sha256"])
        witness_seq = record.get("witness_seq")
        if accepted_seq is not None:
            if seq < accepted_seq:
                errors.append(
                    "witness history signer_pin_bundle_seq rollback detected at "
                    f"witness_seq {witness_seq}: {seq} < {accepted_seq}"
                )
            elif seq == accepted_seq and sha != accepted_sha:
                errors.append(
                    "witness history signer_pin_bundle sequence divergence detected "
                    f"at witness_seq {witness_seq}: bundle_seq {seq}"
                )
        if accepted_seq is None or seq > accepted_seq:
            accepted_seq = seq
            accepted_sha = sha
    return errors


def _scan_archive(
    out_dir: str | os.PathLike[str],
    *,
    allow_unsigned_manifest: bool = False,
) -> dict[str, Any]:
    """扫描归档目录，校验索引哈希链、文件哈希、快照摘要与状态单调性（不验签）。"""
    out = Path(out_dir)
    index_path = out / INDEX_NAME
    latest_path = out / LATEST_NAME
    witness_path = out / WITNESS_NAME
    history_path = out / WITNESS_HISTORY_NAME
    manifest_path = out / WITNESS_HISTORY_MANIFEST_NAME
    manifest_sig_path = out / WITNESS_HISTORY_MANIFEST_SIG_NAME
    segments_dir = out / WITNESS_HISTORY_SEGMENTS_DIR
    errors: list[str] = []
    rows: list[dict[str, Any]] = []
    checkpoints: list[dict[str, Any]] = []
    raw_files: list[bytes] = []
    result: dict[str, Any] = {
        "exists": (
            index_path.exists()
            or latest_path.exists()
            or witness_path.exists()
            or history_path.exists()
            or manifest_path.exists()
            or manifest_sig_path.exists()
            or segments_dir.exists()
        ),
        "out_dir": str(out),
        "valid": False,
        "errors": errors,
        "rows": rows,
        "checkpoints": checkpoints,
        "raw_files": raw_files,
        "witness": None,
        "history": [],
        "history_latest_hash": None,
        "history_manifest": None,
        "history_manifest_present": False,
        "history_manifest_sig_present": False,
        "history_manifest_sig": None,
        "history_manifest_raw": None,
        "history_manifest_sig_sha256": None,
        "history_segment_count": 0,
        "history_sealed_count": 0,
        "history_active_count": 0,
        "history_segments_verified": True,
        "history_layout": [],
    }
    if not result["exists"]:
        errors.append("archive does not exist")
        return result
    if not index_path.exists():
        errors.append(f"{INDEX_NAME} is missing")
    if not latest_path.exists():
        errors.append(f"{LATEST_NAME} is missing")
    if index_path.exists():
        try:
            index_text = index_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"cannot read {INDEX_NAME}: {exc}")
            return result
        lines = index_text.splitlines()
        if not lines:
            errors.append(f"{INDEX_NAME} is empty")
        expected_seq = 1
        expected_prev = GENESIS_HASH
        prev_doc: dict[str, Any] | None = None
        for line_no, line in enumerate(lines, start=1):
            if not line.strip():
                errors.append(f"index line {line_no}: empty line")
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"index line {line_no}: invalid JSON ({exc})")
                continue
            if not isinstance(row, dict):
                errors.append(f"index line {line_no}: not a JSON object")
                continue
            if row.get("version") != ARCHIVE_VERSION:
                errors.append(f"index line {line_no}: unsupported version {row.get('version')!r}")
                continue
            if row.get("archive_seq") != expected_seq:
                errors.append(
                    f"index line {line_no}: archive_seq {row.get('archive_seq')!r} != {expected_seq}"
                )
            if row.get("prev_hash") != expected_prev:
                errors.append(f"index line {line_no}: prev_hash does not match archive chain")
            if not _is_hex64(row.get("entry_hash")) or not hmac.compare_digest(
                str(row.get("entry_hash")), _compute_archive_entry_hash(row)
            ):
                errors.append(f"index line {line_no}: entry_hash mismatch")
            file_name = row.get("file")
            if not isinstance(file_name, str) or not _ENTRY_FILE_RE.fullmatch(file_name):
                errors.append(f"index line {line_no}: invalid checkpoint file name")
                continue
            if not _is_hex64(row.get("sha256")):
                errors.append(f"index line {line_no}: invalid checkpoint sha256")
                continue
            file_path = out / file_name
            if not file_path.is_file():
                errors.append(f"index line {line_no}: checkpoint file missing: {file_name}")
                continue
            try:
                raw = file_path.read_bytes()
            except OSError as exc:
                errors.append(f"index line {line_no}: cannot read {file_name}: {exc}")
                continue
            if not hmac.compare_digest(_sha256_hex(raw), str(row["sha256"])):
                errors.append(f"index line {line_no}: checkpoint file sha256 mismatch: {file_name}")
                continue
            try:
                doc = json.loads(raw.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(f"index line {line_no}: checkpoint file invalid JSON: {exc}")
                continue
            try:
                _validate_checkpoint_structure(doc)
            except CheckpointError as exc:
                errors.append(f"index line {line_no}: {exc}")
                continue
            summary_mismatch = [
                field for field in _SUMMARY_FIELDS if row.get(field) != doc.get(field)
            ]
            if summary_mismatch:
                errors.append(
                    f"index line {line_no}: checkpoint summary mismatch: {','.join(summary_mismatch)}"
                )
                continue
            if prev_doc is not None:
                try:
                    outcome = _evaluate_transition(prev_doc, doc)
                except CheckpointError as exc:
                    errors.append(f"index line {line_no}: {exc}")
                    outcome = None
                if outcome == "unchanged":
                    errors.append(f"index line {line_no}: duplicate chain state in archive")
                elif outcome is None and prev_doc is not None:
                    # 正常推进；若前一行存在错误，errors 已记录且最终 valid=False
                    pass
            rows.append(row)
            checkpoints.append(doc)
            raw_files.append(raw)
            prev_doc = doc
            expected_seq += 1
            expected_prev = str(row.get("entry_hash"))
        if rows and latest_path.exists():
            try:
                latest_raw = latest_path.read_bytes()
                if latest_raw != raw_files[-1]:
                    errors.append(f"{LATEST_NAME} does not match last checkpoint file")
            except OSError as exc:
                errors.append(f"cannot read {LATEST_NAME}: {exc}")
        result["last_row"] = rows[-1] if rows else None
    witness_doc: dict[str, Any] | None = None
    if witness_path.exists():
        if not rows:
            errors.append(f"{WITNESS_NAME}: witness attestation exists without archive entries")
        else:
            try:
                witness_doc = json.loads(witness_path.read_text(encoding="utf-8"))
                _validate_witness_structure(witness_doc)
                _assert_witness_matches_row(witness_doc, rows[-1])
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                witness_doc = None
                errors.append(f"{WITNESS_NAME}: cannot read witness attestation: {exc}")
            except CheckpointError as exc:
                witness_doc = None
                errors.append(f"{WITNESS_NAME}: {exc}")
            else:
                result["witness"] = witness_doc

    history_records: list[dict[str, Any]] = []
    sealed_records: list[dict[str, Any]] = []
    active_records: list[dict[str, Any]] = []
    manifest_present = manifest_path.exists()
    manifest_sig_present = manifest_sig_path.exists()
    manifest_doc: dict[str, Any] | None = None
    manifest_sig_doc: dict[str, Any] | None = None
    manifest_bytes: bytes | None = None
    segments_verified = True
    rows_by_seq = {row.get("archive_seq"): row for row in rows}
    result["history_manifest_sig_present"] = manifest_sig_present

    if manifest_present:
        if not rows:
            errors.append(
                f"{WITNESS_HISTORY_MANIFEST_NAME}: witness history manifest exists without archive entries"
            )
        try:
            manifest_bytes = manifest_path.read_bytes()
            manifest_raw = manifest_bytes.decode("utf-8")
            manifest_json = json.loads(manifest_raw)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            manifest_bytes = None
            errors.append(
                f"{WITNESS_HISTORY_MANIFEST_NAME}: cannot read witness history manifest: {exc}"
            )
            segments_verified = False
        else:
            result["history_manifest_raw"] = manifest_bytes
            try:
                manifest_doc = _validate_history_segment_manifest(manifest_json)
            except CheckpointError as exc:
                errors.append(f"{WITNESS_HISTORY_MANIFEST_NAME}: {exc}")
                segments_verified = False
        if manifest_sig_present:
            try:
                sig_bytes = manifest_sig_path.read_bytes()
                sig_raw = sig_bytes.decode("utf-8")
                sig_json = json.loads(sig_raw)
            except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
                errors.append(
                    f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: cannot read witness history manifest signature: {exc}"
                )
            else:
                result["history_manifest_sig_sha256"] = _sha256_hex(sig_bytes)
                canonical_sig = sig_bytes == (_canonical_json(sig_json) + "\n").encode(
                    "utf-8"
                )
                if not canonical_sig:
                    errors.append(
                        f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: non-canonical JSON bytes"
                    )
                try:
                    sig_doc = _validate_history_manifest_signature(sig_json)
                except CheckpointError as exc:
                    errors.append(f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: {exc}")
                else:
                    if not canonical_sig:
                        pass
                    elif manifest_bytes is None:
                        errors.append(
                            f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: witness history manifest unavailable"
                        )
                    elif not hmac.compare_digest(
                        _sha256_hex(manifest_bytes), sig_doc["manifest_sha256"]
                    ):
                        errors.append(
                            f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: witness history manifest sha256 mismatch"
                        )
                    else:
                        manifest_sig_doc = sig_doc
        elif not allow_unsigned_manifest:
            errors.append(
                f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: witness history manifest signature missing"
            )
    else:
        if segments_dir.exists():
            errors.append(
                f"{WITNESS_HISTORY_SEGMENTS_DIR}: witness history segments directory exists without manifest"
            )
            segments_verified = False
        if manifest_sig_present:
            errors.append(
                f"{WITNESS_HISTORY_MANIFEST_SIG_NAME}: witness history manifest signature exists without manifest"
            )
    result["history_manifest_sig"] = manifest_sig_doc

    if manifest_doc is not None:
        if not segments_dir.is_dir():
            errors.append(
                f"{WITNESS_HISTORY_SEGMENTS_DIR}: witness history segments directory missing"
            )
            segments_verified = False
        else:
            expected_files = {seg["file"] for seg in manifest_doc["segments"]}
            try:
                actual_entries = sorted(path.name for path in segments_dir.iterdir())
            except OSError as exc:
                errors.append(f"cannot read {WITNESS_HISTORY_SEGMENTS_DIR}: {exc}")
                actual_entries = []
                segments_verified = False
            for name in actual_entries:
                if name not in expected_files:
                    errors.append(
                        f"{WITNESS_HISTORY_SEGMENTS_DIR}: unexpected witness history segment entry: {name}"
                    )
                    segments_verified = False
            expected_seq = 1
            expected_prev = GENESIS_HASH
            prev_archive_seq = 0
            for seg in manifest_doc["segments"]:
                idx = seg["segment_index"]
                seg_path = segments_dir / seg["file"]
                if not seg_path.is_file():
                    errors.append(
                        f"witness history segment {idx}: segment file missing: {seg['file']}"
                    )
                    segments_verified = False
                    expected_seq = seg["last_seq"] + 1
                    expected_prev = seg["last_hash"]
                    continue
                try:
                    raw_seg = seg_path.read_bytes()
                except OSError as exc:
                    errors.append(
                        f"witness history segment {idx}: cannot read segment file: {exc}"
                    )
                    segments_verified = False
                    expected_seq = seg["last_seq"] + 1
                    expected_prev = seg["last_hash"]
                    continue
                if not hmac.compare_digest(_sha256_hex(raw_seg), seg["sha256"]):
                    errors.append(f"witness history segment {idx}: sha256 mismatch")
                    segments_verified = False
                try:
                    seg_text = raw_seg.decode("utf-8")
                except UnicodeDecodeError as exc:
                    errors.append(f"witness history segment {idx}: invalid UTF-8 ({exc})")
                    segments_verified = False
                    expected_seq = seg["last_seq"] + 1
                    expected_prev = seg["last_hash"]
                    continue
                seg_lines = seg_text.splitlines()
                if len(seg_lines) != seg["record_count"]:
                    errors.append(
                        f"witness history segment {idx}: record count "
                        f"{len(seg_lines)} != {seg['record_count']}"
                    )
                    segments_verified = False
                seg_records, prev_archive_seq = _parse_witness_history_lines(
                    seg_lines,
                    label_prefix=f"witness history segment {idx} line",
                    expected_seq=expected_seq,
                    expected_prev=expected_prev,
                    prev_archive_seq=prev_archive_seq,
                    rows_by_seq=rows_by_seq,
                    errors=errors,
                )
                if len(seg_records) != seg["record_count"]:
                    segments_verified = False
                if raw_seg != _history_segment_bytes(seg_records):
                    errors.append(f"witness history segment {idx}: non-canonical JSONL bytes")
                    segments_verified = False
                if seg_records:
                    first_hash = _witness_record_hash(seg_records[0])
                    last_hash = _witness_record_hash(seg_records[-1])
                    if (
                        seg_records[0].get("witness_seq") != seg["first_seq"]
                        or seg_records[-1].get("witness_seq") != seg["last_seq"]
                        or first_hash != seg["first_hash"]
                        or last_hash != seg["last_hash"]
                    ):
                        errors.append(
                            f"witness history segment {idx}: segment metadata does not match records"
                        )
                        segments_verified = False
                    expected_prev = last_hash
                else:
                    segments_verified = False
                    expected_prev = seg["last_hash"]
                sealed_records.extend(seg_records)
                expected_seq = seg["last_seq"] + 1

    if history_path.exists():
        if not rows:
            errors.append(
                f"{WITNESS_HISTORY_NAME}: witness history exists without archive entries"
            )
        try:
            history_text = history_path.read_text(encoding="utf-8")
        except OSError as exc:
            errors.append(f"cannot read {WITNESS_HISTORY_NAME}: {exc}")
        else:
            lines = history_text.splitlines()
            if not lines:
                errors.append(f"{WITNESS_HISTORY_NAME} is empty")
            start_seq = manifest_doc["sealed_count"] + 1 if manifest_doc else 1
            start_prev = manifest_doc["last_hash"] if manifest_doc else GENESIS_HASH
            start_archive_seq = max(
                (int(record.get("archive_seq", 0)) for record in sealed_records),
                default=0,
            )
            active_records, _ = _parse_witness_history_lines(
                lines,
                label_prefix="witness history line",
                expected_seq=start_seq,
                expected_prev=start_prev,
                prev_archive_seq=start_archive_seq,
                rows_by_seq=rows_by_seq,
                errors=errors,
            )
    elif manifest_present:
        errors.append(
            f"{WITNESS_HISTORY_NAME}: active witness history missing for segmented archive"
        )

    history_records = [*sealed_records, *active_records]
    errors.extend(_witness_pin_bundle_history_errors(history_records))
    history_present = manifest_present or history_path.exists() or segments_dir.exists()
    result["history"] = history_records
    result["history_manifest"] = manifest_doc
    result["history_manifest_present"] = manifest_present
    result["history_segment_count"] = (
        len(manifest_doc["segments"]) if manifest_doc is not None else 0
    )
    result["history_sealed_count"] = len(sealed_records)
    result["history_active_count"] = len(active_records)
    result["history_segments_verified"] = bool(segments_verified)
    result["history_layout"] = (
        [seg["sha256"] for seg in manifest_doc["segments"]]
        if manifest_doc is not None
        else []
    )
    if history_records:
        result["history_latest_hash"] = _witness_record_hash(history_records[-1])

    if history_present:
        if witness_doc is None:
            if rows:
                errors.append(
                    f"{WITNESS_HISTORY_NAME}: witness history exists without witness attestation"
                )
        elif witness_doc.get("witness_version") == WITNESS_LEGACY_VERSION:
            errors.append(
                f"{WITNESS_HISTORY_NAME}: witness history exists but witness.json is legacy version"
            )
        elif history_records and _canonical_json(history_records[-1]) != _canonical_json(
            witness_doc
        ):
            errors.append("witness.json does not match latest witness history record")
    elif witness_doc is not None and witness_doc.get("witness_version") == WITNESS_VERSION:
        errors.append(f"{WITNESS_HISTORY_NAME}: witness history missing for witness_version=2")
    result["valid"] = not errors
    return result


def _resolve_archive_dirs(
    out_dir: str | os.PathLike[str],
    mirror_dirs: list[str] | tuple[str, ...] = (),
) -> tuple[Path, list[Path]]:
    """规范化主归档与镜像目录，拒绝空路径和重复目录（含解析后的同一路径）。"""
    primary = Path(out_dir)
    if not str(out_dir).strip():
        raise CollectorError("--out-dir must not be empty")
    seen = {str(primary.resolve())}
    mirrors: list[Path] = []
    for raw in mirror_dirs or ():
        if not str(raw).strip():
            raise CollectorError("--mirror-dir must not be empty")
        path = Path(raw)
        key = str(path.resolve())
        if key in seen:
            raise CollectorError(f"mirror directory duplicates another archive directory: {path}")
        seen.add(key)
        mirrors.append(path)
    return primary, mirrors


def _verify_single_archive(
    out_dir: str | os.PathLike[str],
    *,
    check_signatures: bool,
    allow_unsigned: bool,
    public_keys: list[str] | tuple[str, ...],
    hmac_key: str,
    revoked_key_ids: list[str] | tuple[str, ...],
    revocation_list: Any,
    revocation_public_key: str,
    witness_public_keys: list[str] | tuple[str, ...] = (),
    witness_revoked_key_ids: list[str] | tuple[str, ...] = (),
    witness_manifest_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchor_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    witness_role_separation_policy: str = "compat",
) -> dict[str, Any]:
    scan = _scan_archive(out_dir)
    errors = list(scan["errors"])
    if check_signatures:
        for index, doc in enumerate(scan["checkpoints"], start=1):
            try:
                verify_checkpoint_document(
                    doc,
                    public_keys=public_keys,
                    hmac_key=hmac_key,
                    revoked_key_ids=revoked_key_ids,
                    revocation_list=revocation_list,
                    revocation_public_key=revocation_public_key,
                    allow_unsigned=allow_unsigned,
                )
            except CheckpointError as exc:
                errors.append(f"archive entry {index} signature: {exc}")
    last_doc = scan["checkpoints"][-1] if scan["checkpoints"] else {}
    last_row = scan["rows"][-1] if scan["rows"] else None
    witness_doc = scan.get("witness")
    history_records = scan.get("history") or []
    rows_by_seq = {row.get("archive_seq"): row for row in scan["rows"]}
    witness_present = (Path(out_dir) / WITNESS_NAME).exists()
    history_present = bool(scan.get("history_manifest_present")) or (
        Path(out_dir) / WITNESS_HISTORY_NAME
    ).exists()
    witness_verified = False
    history_verified = False
    manifest_sig_verified = False
    manifest_sig_meta: dict[str, Any] = {}
    witness_report: dict[str, Any] | None = None
    manifest_present = bool(scan.get("history_manifest_present"))
    effective_manifest_public_keys = (
        list(witness_manifest_public_keys)
        if witness_manifest_public_keys
        else list(witness_public_keys)
    )
    effective_anchor_public_keys = (
        list(witness_anchor_public_keys)
        if witness_anchor_public_keys
        else list(witness_public_keys)
    )
    if (
        manifest_present
        and scan.get("history_manifest") is not None
        and scan.get("history_manifest_sig") is not None
    ):
        manifest_sig_meta = scan["history_manifest_sig"]
        if effective_manifest_public_keys:
            try:
                manifest_sig_report = _verify_history_manifest_signature(
                    scan["history_manifest_sig"],
                    scan["history_manifest_raw"],
                    public_keys=effective_manifest_public_keys,
                    revoked_key_ids=witness_revoked_key_ids,
                )
                manifest_sig_verified = True
                manifest_sig_meta = {**manifest_sig_meta, **manifest_sig_report}
            except CheckpointError as exc:
                errors.append(f"witness history manifest signature: {exc}")
            if manifest_sig_verified:
                try:
                    manifest_ts = _parse_utc_timestamp(
                        scan["history_manifest"].get("updated_at"),
                        "witness history manifest updated_at",
                    )
                    sig_ts = _parse_utc_timestamp(
                        scan["history_manifest_sig"].get("signed_at"),
                        "witness history manifest signature signed_at",
                    )
                    if sig_ts < manifest_ts:
                        errors.append(
                            "witness history manifest signature: signed_at precedes manifest updated_at"
                        )
                        manifest_sig_verified = False
                    sealed_count = int(scan["history_manifest"].get("sealed_count") or 0)
                    if sealed_count > 0 and sealed_count <= len(history_records):
                        last_sealed_ts = _parse_utc_timestamp(
                            history_records[sealed_count - 1].get("witnessed_at"),
                            "witness witnessed_at",
                        )
                        if manifest_ts < last_sealed_ts:
                            errors.append(
                                "witness history manifest updated_at precedes last sealed witness record"
                            )
                            manifest_sig_verified = False
                except CheckpointError as exc:
                    errors.append(f"witness history manifest timestamp: {exc}")
                    manifest_sig_verified = False
        elif check_signatures:
            errors.append(
                "witness history manifest signature present; trusted witness public key required"
            )
    if witness_present and witness_doc is not None:
        if witness_public_keys:
            current_ok = False
            try:
                witness_report = verify_witness_document(
                    witness_doc,
                    public_keys=witness_public_keys,
                    revoked_key_ids=witness_revoked_key_ids,
                    expected_row=last_row,
                )
                current_ok = True
            except CheckpointError as exc:
                errors.append(f"witness attestation: {exc}")
            history_ok = True
            previous_ts: datetime | None = None
            if history_records:
                for index, record in enumerate(history_records, start=1):
                    try:
                        verify_witness_document(
                            record,
                            public_keys=witness_public_keys,
                            revoked_key_ids=witness_revoked_key_ids,
                            expected_row=rows_by_seq.get(record.get("archive_seq")),
                        )
                    except CheckpointError as exc:
                        errors.append(f"witness history entry {index}: {exc}")
                        history_ok = False
                    try:
                        record_ts = _parse_utc_timestamp(
                            record.get("witnessed_at"), "witness witnessed_at"
                        )
                    except CheckpointError:
                        record_ts = None
                    if record_ts is not None:
                        if previous_ts is not None and record_ts < previous_ts:
                            errors.append(
                                f"witness history entry {index}: "
                                "witness history timestamp rollback detected"
                            )
                            history_ok = False
                        previous_ts = record_ts
                history_verified = history_ok
            if witness_doc.get("witness_version") == WITNESS_VERSION:
                witness_verified = (
                    current_ok
                    and history_present
                    and bool(history_records)
                    and history_ok
                    and (not manifest_present or manifest_sig_verified)
                )
            else:
                witness_verified = current_ok
        elif check_signatures:
            errors.append("witness attestation present; trusted witness public key required")
    elif not witness_present and witness_public_keys:
        errors.append("witness attestation missing")
    anchor_reports: list[dict[str, Any]] = []
    anchor_key_ids: list[str] = []
    for index, anchor in enumerate(witness_anchors, start=1):
        try:
            signature_report = _verify_witness_anchor_signature(
                anchor,
                public_keys=effective_anchor_public_keys,
                revoked_key_ids=witness_revoked_key_ids,
            )
            anchor_report = {
                **_verify_witness_anchor(anchor, history_records),
                **signature_report,
            }
            anchor_reports.append(anchor_report)
            anchor_key_ids.append(signature_report["witness_key_id"])
        except CheckpointError as exc:
            errors.append(f"witness anchor {index}: {exc}")
    anchor_consistent, anchor_divergence_error = _witness_anchor_divergence(
        witness_anchors
    )
    if anchor_divergence_error:
        errors.append(anchor_divergence_error)
    anchor_verified = (
        bool(witness_anchors)
        and len(anchor_reports) == len(witness_anchors)
        and anchor_consistent
    )
    anchor_signature_verified = bool(witness_anchors) and len(anchor_reports) == len(
        witness_anchors
    )
    anchor_signed = bool(witness_anchors) and all(
        len(_anchor_signature_fields_present(anchor)) == len(_ANCHOR_SIGNATURE_FIELDS)
        for anchor in witness_anchors
    )
    witness_meta = witness_report or witness_doc or {}
    role_separation_policy = _normalize_role_separation_policy(
        witness_role_separation_policy
    )
    role_separation_errors = _archive_role_separation_errors(
        witness_meta.get("witness_key_id"),
        manifest_sig_meta.get("witness_key_id") if manifest_sig_meta else None,
        anchor_key_ids,
        manifest_present=manifest_present,
    )
    if role_separation_policy == "strict":
        errors.extend(
            f"witness role separation: {item}" for item in role_separation_errors
        )
    witness_hash = _witness_record_hash(witness_doc) if witness_doc else None
    report: dict[str, Any] = {
        "status": "valid" if not errors else "invalid",
        "valid": not errors,
        "out_dir": str(Path(out_dir)),
        "entry_count": len(scan["rows"]),
        "archive_seq": last_row.get("archive_seq") if last_row else 0,
        "last_seq": last_doc.get("last_seq"),
        "first_seq": last_doc.get("first_seq"),
        "head_hash": last_doc.get("head_hash"),
        "checked_lines": last_doc.get("checked_lines"),
        "chained_entries": last_doc.get("chained_entries"),
        "legacy_entries": last_doc.get("legacy_entries"),
        "signature_algorithm": last_doc.get("signature_algorithm"),
        "key_id": last_doc.get("key_id"),
        "signatures_checked": bool(check_signatures),
        "signature_required": not allow_unsigned,
        "witness_present": witness_present,
        "witness_required": bool(witness_public_keys),
        "witness_verified": witness_verified,
        "witness_version": witness_meta.get("witness_version"),
        "witness_key_id": witness_meta.get("witness_key_id"),
        "witness_public_key": witness_meta.get("witness_public_key"),
        "witnessed_at": witness_meta.get("witnessed_at"),
        "witness_archive_seq": witness_meta.get("archive_seq"),
        "witness_seq": witness_meta.get("witness_seq"),
        "witness_prev_hash": witness_meta.get("prev_witness_hash"),
        "witness_hash": witness_hash,
        "witness_signer_call_audit_prefix": witness_meta.get(
            "signer_call_audit_prefix"
        ),
        "witness_history_present": history_present,
        "witness_history_count": len(history_records),
        "witness_history_verified": history_verified,
        "witness_history_latest_hash": scan.get("history_latest_hash"),
        "witness_history_manifest_present": manifest_present,
        "witness_history_manifest_signed": bool(scan.get("history_manifest_sig_present")),
        "witness_history_manifest_signature_verified": manifest_sig_verified,
        "witness_history_manifest_signature_key_id": manifest_sig_meta.get(
            "witness_key_id"
        ),
        "witness_history_manifest_signature_signed_at": manifest_sig_meta.get(
            "signed_at"
        ),
        "witness_history_segment_count": int(scan.get("history_segment_count") or 0),
        "witness_history_sealed_count": int(scan.get("history_sealed_count") or 0),
        "witness_history_active_count": int(scan.get("history_active_count") or 0),
        "witness_history_segments_verified": bool(
            scan.get("history_segments_verified", True)
        ),
        "witness_anchor_required": bool(witness_anchors),
        "witness_anchor_count": len(witness_anchors),
        "witness_anchor_consistent": anchor_consistent,
        "witness_anchor_verified": anchor_verified,
        "witness_anchor_signed": anchor_signed,
        "witness_anchor_signature_verified": anchor_signature_verified,
        "witness_anchor_signature_key_ids": sorted(set(anchor_key_ids)),
        "witness_anchor_reports": anchor_reports,
        "witness_role_separation_policy": role_separation_policy,
        "witness_role_separation_valid": not role_separation_errors,
        "witness_role_separation_errors": role_separation_errors,
        "errors": errors,
    }
    return report


_MIRROR_COMPARE_FIELDS = (
    "archive_seq",
    "file",
    "sha256",
    "prev_hash",
    "entry_hash",
    "saved_at",
)


def verify_archive(
    out_dir: str | os.PathLike[str],
    *,
    mirror_dirs: list[str] | tuple[str, ...] = (),
    check_signatures: bool = True,
    allow_unsigned: bool = False,
    public_keys: list[str] | tuple[str, ...] = (),
    hmac_key: str = "",
    revoked_key_ids: list[str] | tuple[str, ...] = (),
    revocation_list: Any = None,
    revocation_public_key: str = "",
    witness_public_keys: list[str] | tuple[str, ...] = (),
    witness_revoked_key_ids: list[str] | tuple[str, ...] = (),
    witness_manifest_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchor_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchors: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
    witness_role_separation_policy: str = "compat",
) -> dict[str, Any]:
    """校验主归档与所有镜像的结构、签名、见证签名、历史链、锚点以及跨副本一致性。"""
    role_separation_policy = _normalize_role_separation_policy(
        witness_role_separation_policy
    )
    if role_separation_policy == "strict":
        if not witness_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness public key"
            )
        if not witness_manifest_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness manifest public key"
            )
        if witness_anchors and not witness_anchor_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness anchor public key "
                "when witness anchors are configured"
            )
    primary, mirrors = _resolve_archive_dirs(out_dir, mirror_dirs)
    dirs = [primary, *mirrors]
    options = {
        "check_signatures": check_signatures,
        "allow_unsigned": allow_unsigned,
        "public_keys": public_keys,
        "hmac_key": hmac_key,
        "revoked_key_ids": revoked_key_ids,
        "revocation_list": revocation_list,
        "revocation_public_key": revocation_public_key,
        "witness_public_keys": witness_public_keys,
        "witness_revoked_key_ids": witness_revoked_key_ids,
        "witness_manifest_public_keys": witness_manifest_public_keys,
        "witness_anchor_public_keys": witness_anchor_public_keys,
        "witness_anchors": witness_anchors,
        "witness_role_separation_policy": role_separation_policy,
    }
    reports = [_verify_single_archive(path, **options) for path in dirs]
    combined_errors: list[str] = []
    for index, (path, report) in enumerate(zip(dirs, reports)):
        prefix = f"[{path}] " if index > 0 else ""
        for error in report["errors"]:
            combined_errors.append(prefix + error)

    if len(dirs) == 1:
        mirrors_consistent = True
        witness_history_consistent = True
    else:
        mirrors_consistent = all(report["valid"] for report in reports)
        witness_history_consistent = all(report["valid"] for report in reports)
        if mirrors_consistent:
            scans = [_scan_archive(path) for path in dirs]
            primary_rows = scans[0]["rows"]
            primary_history = [
                _canonical_json(record) for record in scans[0].get("history") or []
            ]
            primary_manifest = scans[0].get("history_manifest")
            primary_layout = (
                _canonical_json(primary_manifest) if primary_manifest else None,
                scans[0].get("history_layout") or [],
                scans[0].get("history_manifest_sig_sha256"),
            )
            for index in range(1, len(dirs)):
                rows = scans[index]["rows"]
                label = f"[{dirs[index]}] archive divergence detected: "
                if len(rows) != len(primary_rows):
                    combined_errors.append(
                        label
                        + f"archive entry count {len(rows)} != {len(primary_rows)} ({dirs[0]})"
                    )
                    mirrors_consistent = False
                else:
                    for row_index, (expected_row, actual_row) in enumerate(
                        zip(primary_rows, rows), start=1
                    ):
                        mismatch = next(
                            (
                                field
                                for field in _MIRROR_COMPARE_FIELDS
                                if expected_row.get(field) != actual_row.get(field)
                            ),
                            None,
                        )
                        if mismatch is not None:
                            combined_errors.append(
                                label
                                + f"archive_seq {row_index}: {mismatch} differs from {dirs[0]}"
                            )
                            mirrors_consistent = False
                            break
                history = [
                    _canonical_json(record) for record in scans[index].get("history") or []
                ]
                if history != primary_history:
                    combined_errors.append(
                        label + f"witness history differs from {dirs[0]}"
                    )
                    mirrors_consistent = False
                    witness_history_consistent = False
                item_manifest = scans[index].get("history_manifest")
                item_layout = (
                    _canonical_json(item_manifest) if item_manifest else None,
                    scans[index].get("history_layout") or [],
                    scans[index].get("history_manifest_sig_sha256"),
                )
                if item_layout != primary_layout:
                    combined_errors.append(
                        label + f"witness history segment layout differs from {dirs[0]}"
                    )
                    mirrors_consistent = False
                    witness_history_consistent = False

    report = reports[0].copy()
    report["errors"] = combined_errors
    report["valid"] = all(item["valid"] for item in reports) and (
        len(dirs) == 1 or mirrors_consistent
    )
    report["status"] = "valid" if report["valid"] else "invalid"
    report["mirror_dirs"] = [str(path) for path in mirrors]
    report["mirror_count"] = len(mirrors)
    report["mirrors_consistent"] = mirrors_consistent if len(dirs) > 1 else True
    report["witness_history_consistent"] = (
        witness_history_consistent if len(dirs) > 1 else True
    )
    report["archives"] = [
        {
            key: item.get(key)
            for key in (
                "out_dir",
                "valid",
                "status",
                "entry_count",
                "archive_seq",
                "last_seq",
                "first_seq",
                "head_hash",
                "checked_lines",
                "chained_entries",
                "legacy_entries",
                "signature_algorithm",
                "key_id",
                "witness_present",
                "witness_required",
                "witness_verified",
                "witness_version",
                "witness_key_id",
                "witness_archive_seq",
                "witness_seq",
                "witness_hash",
                "witness_signer_call_audit_prefix",
                "witness_history_present",
                "witness_history_count",
                "witness_history_verified",
                "witness_history_latest_hash",
                "witness_history_manifest_present",
                "witness_history_manifest_signed",
                "witness_history_manifest_signature_verified",
                "witness_history_manifest_signature_key_id",
                "witness_history_segment_count",
                "witness_history_sealed_count",
                "witness_history_active_count",
                "witness_history_segments_verified",
                "witness_anchor_required",
                "witness_anchor_count",
                "witness_anchor_consistent",
                "witness_anchor_verified",
                "witness_anchor_signed",
                "witness_anchor_signature_verified",
                "witness_anchor_signature_key_ids",
                "witness_role_separation_policy",
                "witness_role_separation_valid",
                "witness_role_separation_errors",
                "errors",
            )
        }
        for item in reports
    ]
    return report


def _append_doc(
    out_dir: str | os.PathLike[str],
    doc: dict[str, Any],
    verification: dict[str, Any],
    *,
    saved_at: str | None = None,
    allow_unsigned_manifest: bool = False,
) -> dict[str, Any]:
    """在当前归档末尾追加一份已验签检查点；返回不含 checkpoint 摘要的基础结果。"""
    out = Path(out_dir)
    scan = _scan_archive(out, allow_unsigned_manifest=allow_unsigned_manifest)
    if scan["exists"] and not scan["valid"]:
        raise CheckpointError(
            "archive integrity check failed: " + "; ".join(scan["errors"][:3])
        )
    out.mkdir(parents=True, exist_ok=True)
    index_path = out / INDEX_NAME
    latest_path = out / LATEST_NAME
    rows = scan["rows"]
    checkpoints = scan["checkpoints"]
    old_index_bytes = index_path.read_bytes() if index_path.exists() else b""
    if rows:
        outcome = _evaluate_transition(checkpoints[-1], doc)
        if outcome == "unchanged":
            last_row = rows[-1]
            return {
                "status": "unchanged",
                "out_dir": str(out),
                "archive_seq": last_row["archive_seq"],
                "file": last_row["file"],
                "sha256": last_row["sha256"],
                "entry_hash": last_row["entry_hash"],
                "prev_hash": last_row.get("prev_hash"),
                "latest_path": str(latest_path),
                "saved_at": last_row.get("saved_at"),
            }
        next_seq = len(rows) + 1
        prev_hash = str(rows[-1]["entry_hash"])
    else:
        next_seq = 1
        prev_hash = GENESIS_HASH
    file_name = f"checkpoint_{next_seq:08d}.json"
    doc_bytes = _serialize_checkpoint(doc)
    doc_sha = _sha256_hex(doc_bytes)
    timestamp = saved_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    row: dict[str, Any] = {
        "version": ARCHIVE_VERSION,
        "archive_seq": next_seq,
        "saved_at": timestamp,
        "file": file_name,
        "sha256": doc_sha,
        "prev_hash": prev_hash,
    }
    for field in _SUMMARY_FIELDS:
        row[field] = doc.get(field)
    row["entry_hash"] = _compute_archive_entry_hash(row)
    row_bytes = (_canonical_json(row) + "\n").encode("utf-8")
    target = out / file_name
    created_target = False
    if target.exists():
        try:
            existing = target.read_bytes()
        except OSError as exc:
            raise CheckpointError(f"cannot read existing archive entry {file_name}: {exc}") from exc
        if existing != doc_bytes:
            raise CheckpointError(
                f"archive entry file already exists with different content: {file_name}"
            )
    else:
        _atomic_write(target, doc_bytes)
        created_target = True
    try:
        _atomic_write(index_path, old_index_bytes + row_bytes)
        _atomic_write(latest_path, doc_bytes)
    except Exception as exc:
        # 若索引尚未更新，清理本次新建但未被索引引用的快照文件；保持失败关闭
        try:
            index_unchanged = (
                index_path.exists() and index_path.read_bytes() == old_index_bytes
            ) or (not index_path.exists() and old_index_bytes == b"")
            if created_target and index_unchanged and target.exists():
                target.unlink()
        except OSError:
            pass
        raise CheckpointError(f"failed to persist archive entry: {exc}") from exc
    return {
        "status": "stored",
        "out_dir": str(out),
        "archive_seq": next_seq,
        "file": file_name,
        "sha256": doc_sha,
        "entry_hash": row["entry_hash"],
        "prev_hash": prev_hash,
        "latest_path": str(latest_path),
        "saved_at": timestamp,
    }


def _resolve_witness_base_history(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """选取最长见证历史，要求其余副本历史是其精确前缀且同长副本段布局一致。"""
    histories = [list(item.get("history") or []) for item in items]
    max_len = max(len(history) for history in histories)
    base_history = next(history for history in histories if len(history) == max_len)
    base_keys = [_canonical_json(record) for record in base_history]
    layouts: list[tuple[str | None, list[str]]] = []
    for item, history in zip(items, histories):
        keys = [_canonical_json(record) for record in history]
        if len(history) > max_len or keys != base_keys[: len(history)]:
            raise CheckpointError(
                f"witness history divergence detected ({item['out_dir']})"
            )
        if len(history) == max_len:
            manifest = item.get("history_manifest")
            layouts.append(
                (
                    _canonical_json(manifest) if manifest else None,
                    [seg["sha256"] for seg in manifest["segments"]] if manifest else [],
                )
            )
    if layouts and any(layout != layouts[0] for layout in layouts[1:]):
        raise CheckpointError("witness history segment layout differs across archives")
    return base_history


def _read_existing_witness_anchor(path: Path) -> dict[str, Any]:
    if path.is_dir():
        raise CheckpointError(f"witness anchor path is a directory: {path}")
    try:
        existing_doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise CheckpointError(f"cannot read witness anchor ({path}): {exc}") from exc
    try:
        _validate_witness_anchor_structure(existing_doc)
    except CheckpointError as exc:
        raise CheckpointError(f"witness anchor invalid ({path}): {exc}") from exc
    return existing_doc


def _verify_existing_witness_anchor_signature(
    anchor: dict[str, Any],
    *,
    public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
) -> dict[str, Any] | None:
    """校验既有一锚点签名；无签名旧锚点返回 None 以允许采集时迁移补签。"""
    if not _anchor_signature_fields_present(anchor):
        return None
    return _verify_witness_anchor_signature(
        anchor, public_keys=public_keys, revoked_key_ids=revoked_key_ids
    )


def _preflight_witness_anchor_files(
    anchor_paths: list[str] | tuple[str, ...],
    base_history: list[dict[str, Any]],
    *,
    witness_public_keys: list[str] | tuple[str, ...] = (),
    witness_revoked_key_ids: list[str] | tuple[str, ...] = (),
    anchor_bootstrap: bool = False,
) -> None:
    """在修改任何归档文件前检查已有锚点，拒绝签名非法、领先（回滚）或历史分叉。"""
    existing_anchors: list[tuple[Path, dict[str, Any]]] = []
    for raw in anchor_paths or ():
        if not str(raw).strip():
            raise CheckpointError("witness anchor path empty")
        path = Path(raw)
        if not path.exists():
            if not anchor_bootstrap:
                raise CheckpointError(
                    f"witness anchor missing ({path}): use --witness-anchor-bootstrap to initialize"
                )
            continue
        existing = _read_existing_witness_anchor(path)
        try:
            _verify_existing_witness_anchor_signature(
                existing,
                public_keys=witness_public_keys,
                revoked_key_ids=witness_revoked_key_ids,
            )
        except CheckpointError as exc:
            raise CheckpointError(
                f"witness anchor signature check failed ({path}): {exc}"
            ) from exc
        meta = _validate_witness_anchor_structure(existing)
        existing_anchors.append((path, existing))
        anchor_seq = meta["witness_seq"]
        if anchor_seq > len(base_history):
            raise CheckpointError(
                f"witness anchor rollback detected ({path}): "
                f"history seq {len(base_history)} < anchor seq {anchor_seq}"
            )
        prior = base_history[anchor_seq - 1]
        if (
            meta["witness_hash"] != _witness_record_hash(prior)
            or meta["archive_seq"] != prior.get("archive_seq")
            or meta["entry_hash"] != prior.get("entry_hash")
        ):
            raise CheckpointError(
                f"witness anchor mismatch ({path}): anchor witness_seq "
                f"{anchor_seq} does not match witness history"
            )
        anchor_ts = _parse_utc_timestamp(meta["updated_at"], "witness anchor updated_at")
        prior_ts = _parse_utc_timestamp(
            prior.get("witnessed_at"), "witness history witnessed_at"
        )
        if anchor_ts != prior_ts:
            raise CheckpointError(
                f"witness anchor timestamp mismatch ({path}): anchor witness_seq "
                f"{anchor_seq} updated_at does not match witness history"
            )
    _assert_witness_anchors_consistent(existing_anchors)


def _prepare_witness_anchors(
    anchor_paths: list[str] | tuple[str, ...],
    history_records: list[dict[str, Any]],
    doc: dict[str, Any],
    timestamp: str,
    *,
    signer: dict[str, Any] | None = None,
    trust_public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
    anchor_bootstrap: bool = False,
    audit_prefix: dict[str, Any] | None = None,
) -> list[tuple[Path, dict[str, Any]]]:
    """预检外部见证锚点，拒绝签名非法/回滚/同序号分叉；返回待写入的已签名锚点。"""
    audit_fields = (
        _witness_signer_call_audit_fields(audit_prefix)
        if audit_prefix is not None
        else None
    )
    prepared: list[tuple[Path, dict[str, Any]]] = []
    existing_anchors: list[tuple[Path, dict[str, Any]]] = []
    new_witness_hash = _witness_record_hash(doc)
    new_ts = _parse_utc_timestamp(timestamp, "witness anchor updated_at")
    trust_keys = list(trust_public_keys)
    if signer is not None and signer["public_key"] not in trust_keys:
        trust_keys.append(signer["public_key"])
    for raw in anchor_paths or ():
        if not str(raw).strip():
            raise CheckpointError("witness anchor path empty")
        path = Path(raw)
        anchor = {
            "anchor_version": ANCHOR_VERSION,
            "updated_at": timestamp,
            "witness_seq": doc["witness_seq"],
            "witness_hash": new_witness_hash,
            "archive_seq": doc["archive_seq"],
            "entry_hash": doc["entry_hash"],
        }
        if audit_fields is not None:
            anchor.update(audit_fields)
        if path.exists():
            existing = _read_existing_witness_anchor(path)
            try:
                _verify_existing_witness_anchor_signature(
                    existing,
                    public_keys=trust_keys,
                    revoked_key_ids=revoked_key_ids,
                )
            except CheckpointError as exc:
                raise CheckpointError(
                    f"witness anchor signature check failed ({path}): {exc}"
                ) from exc
            meta = _validate_witness_anchor_structure(existing)
            existing_ts = _parse_utc_timestamp(
                meta["updated_at"], "witness anchor updated_at"
            )
            if new_ts < existing_ts:
                raise CheckpointError(
                    f"witness anchor timestamp rollback detected ({path}): "
                    f"new updated_at {timestamp} < anchor updated_at {meta['updated_at']}"
                )
            existing_anchors.append((path, existing))
            if meta["witness_seq"] > doc["witness_seq"]:
                raise CheckpointError(
                    f"witness anchor rollback detected ({path}): "
                    f"anchor seq {meta['witness_seq']} > new seq {doc['witness_seq']}"
                )
            if meta["witness_seq"] == doc["witness_seq"]:
                if (
                    meta["witness_hash"] != new_witness_hash
                    or meta["archive_seq"] != anchor["archive_seq"]
                    or meta["entry_hash"] != anchor["entry_hash"]
                ):
                    raise CheckpointError(
                        f"witness anchor equivocation detected ({path}): "
                        f"same witness_seq {doc['witness_seq']} differs"
                    )
                if existing_ts != _parse_utc_timestamp(
                    doc.get("witnessed_at"), "witness witnessed_at"
                ):
                    raise CheckpointError(
                        f"witness anchor timestamp mismatch ({path}): anchor witness_seq "
                        f"{doc['witness_seq']} updated_at does not match witness record"
                    )
            else:
                prior = history_records[meta["witness_seq"] - 1]
                if (
                    meta["witness_hash"] != _witness_record_hash(prior)
                    or meta["archive_seq"] != prior.get("archive_seq")
                    or meta["entry_hash"] != prior.get("entry_hash")
                ):
                    raise CheckpointError(
                        f"witness anchor mismatch ({path}): anchor witness_seq "
                        f"{meta['witness_seq']} does not match witness history"
                    )
                if existing_ts != _parse_utc_timestamp(
                    prior.get("witnessed_at"), "witness history witnessed_at"
                ):
                    raise CheckpointError(
                        f"witness anchor timestamp mismatch ({path}): anchor witness_seq "
                        f"{meta['witness_seq']} updated_at does not match witness history"
                    )
        elif not anchor_bootstrap:
            raise CheckpointError(
                f"witness anchor missing ({path}): use --witness-anchor-bootstrap to initialize"
            )
        if signer is None:
            raise CheckpointError("witness anchor signing key required")
        prepared.append(
            (path, _build_signed_witness_anchor(anchor, signer, timestamp))
        )
    _assert_witness_anchors_consistent(existing_anchors)
    return prepared


def _commit_witness_anchors(prepared: list[tuple[Path, dict[str, Any]]]) -> None:
    for path, anchor in prepared:
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            _atomic_write(path, (_canonical_json(anchor) + "\n").encode("utf-8"))
        except Exception as exc:
            raise CheckpointError(f"failed to persist witness anchor ({path}): {exc}") from exc


def _plan_witness_history_write(
    base_history: list[dict[str, Any]],
    existing_manifest: dict[str, Any] | None,
    doc: dict[str, Any],
    *,
    max_records: int,
    timestamp: str,
    signer: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """计算本次见证写入后的分段/活动历史、清单及其签名，不修改磁盘。"""
    sealed_count = existing_manifest["sealed_count"] if existing_manifest else 0
    if sealed_count > len(base_history):
        raise CheckpointError("witness history manifest sealed_count exceeds history")
    existing_metas = (
        [dict(seg) for seg in existing_manifest["segments"]] if existing_manifest else []
    )
    existing_files: list[tuple[dict[str, Any], bytes]] = []
    offset = 0
    for seg in existing_metas:
        chunk = base_history[offset : offset + seg["record_count"]]
        try:
            built_meta, built_data = _build_history_segment(seg["segment_index"], chunk)
        except CheckpointError as exc:
            raise CheckpointError(
                "witness history manifest inconsistent with history: " + str(exc)
            ) from exc
        if built_meta != seg:
            raise CheckpointError(
                "witness history manifest inconsistent with history: "
                f"segment {seg['segment_index']}"
            )
        existing_files.append((seg, built_data))
        offset += seg["record_count"]
    if offset != sealed_count:
        raise CheckpointError(
            "witness history manifest sealed_count does not match segment records"
        )
    active_records = [*base_history[sealed_count:], doc]
    new_segment_files: list[tuple[dict[str, Any], bytes]] = []
    if max_records > 0:
        while len(active_records) > max_records:
            chunk = active_records[:max_records]
            active_records = active_records[max_records:]
            index = len(existing_metas) + len(new_segment_files) + 1
            meta, data = _build_history_segment(index, chunk)
            new_segment_files.append((meta, data))
    segment_files = [*existing_files, *new_segment_files]
    all_records = [*base_history, doc]
    if new_segment_files:
        segments_meta = [meta for meta, _ in segment_files]
        manifest: dict[str, Any] | None = {
            "manifest_version": WITNESS_HISTORY_MANIFEST_VERSION,
            "updated_at": timestamp,
            "segment_count": len(segments_meta),
            "sealed_count": sum(meta["record_count"] for meta in segments_meta),
            "last_seq": segments_meta[-1]["last_seq"],
            "last_hash": segments_meta[-1]["last_hash"],
            "segments": segments_meta,
        }
        manifest_data: bytes | None = (
            _canonical_json(manifest) + "\n"
        ).encode("utf-8")
    elif existing_manifest is not None:
        manifest = existing_manifest
        manifest_data = (_canonical_json(existing_manifest) + "\n").encode("utf-8")
    else:
        manifest = None
        manifest_data = None
    if not active_records:
        raise CheckpointError("witness history active records cannot be empty")
    if manifest is not None:
        if manifest["sealed_count"] + len(active_records) != len(all_records):
            raise CheckpointError("witness history partition mismatch")
        if signer is None:
            raise CheckpointError("witness history manifest signing key required")
        manifest_sig, manifest_sig_data = _build_history_manifest_signature(
            manifest_data, signer, timestamp
        )
    else:
        manifest_sig = None
        manifest_sig_data = None
    return {
        "all_records": all_records,
        "active_records": active_records,
        "active_data": _history_segment_bytes(active_records),
        "manifest": manifest,
        "manifest_data": manifest_data,
        "manifest_sig": manifest_sig,
        "manifest_sig_data": manifest_sig_data,
        "segment_files": segment_files,
        "new_segment_files": new_segment_files,
    }


def _write_witness_for_items(
    items: list[dict[str, Any]],
    signer: dict[str, Any],
    *,
    witnessed_at: str | None = None,
    anchor_paths: list[str] | tuple[str, ...] = (),
    max_records: int = 0,
    trust_public_keys: list[str] | tuple[str, ...] = (),
    revoked_key_ids: list[str] | tuple[str, ...] = (),
    anchor_bootstrap: bool = False,
    manifest_signer: dict[str, Any] | None = None,
    anchor_signer: dict[str, Any] | None = None,
    anchor_trust_public_keys: list[str] | tuple[str, ...] = (),
    signer_pin_status: dict[str, bool] | None = None,
    pin_bundle: dict[str, Any] | None = None,
    audit_recorder: _SignerCallAuditRecorder | None = None,
) -> dict[str, Any]:
    """为各副本签发 witness v2，按阈值分段历史链并单调更新已签名外部锚点。"""
    if not items or any(not item["rows"] for item in items):
        raise CheckpointError("cannot attest empty archive")
    if not _is_int(max_records) or max_records < 0:
        raise CheckpointError("witness history max records must be a non-negative integer")
    resolved_manifest_signer = manifest_signer or signer
    resolved_anchor_signer = anchor_signer or signer
    anchor_trust_keys = _role_trust_keys(
        anchor_trust_public_keys,
        trust_public_keys,
        signer=resolved_anchor_signer,
    )
    heads = [item["rows"][-1] for item in items]
    base = heads[0]
    compare_fields = (
        "archive_seq",
        "file",
        "sha256",
        "prev_hash",
        "entry_hash",
        "saved_at",
    )
    for item, row in zip(items, heads):
        if any(row.get(field) != base.get(field) for field in compare_fields):
            raise CheckpointError(
                f"witness attestation requires identical archive heads ({item['out_dir']})"
            )
    base_history = _resolve_witness_base_history(items)
    _preflight_witness_anchor_files(
        anchor_paths,
        base_history,
        witness_public_keys=anchor_trust_keys,
        witness_revoked_key_ids=revoked_key_ids,
        anchor_bootstrap=anchor_bootstrap,
    )
    created_anchors = [
        str(Path(raw))
        for raw in anchor_paths or ()
        if str(raw).strip() and not Path(raw).exists()
    ]
    next_seq = len(base_history) + 1
    prev_witness_hash = (
        _witness_record_hash(base_history[-1]) if base_history else GENESIS_HASH
    )
    audit_prefix = (
        audit_recorder.prefix_snapshot() if audit_recorder is not None else None
    )
    doc = _build_witness_doc(
        base,
        signer,
        witnessed_at=witnessed_at,
        witness_seq=next_seq,
        prev_witness_hash=prev_witness_hash,
        signer_pin_bundle=pin_bundle,
        audit_prefix=audit_prefix,
    )
    data = _serialize_witness(doc)
    new_ts = _parse_utc_timestamp(doc["witnessed_at"], "witness witnessed_at")
    if base_history:
        latest_ts = _parse_utc_timestamp(
            base_history[-1].get("witnessed_at"), "witness history witnessed_at"
        )
        if new_ts < latest_ts:
            raise CheckpointError(
                f"witness history timestamp rollback detected: witnessed_at "
                f"{doc['witnessed_at']} < latest {base_history[-1].get('witnessed_at')}"
            )
    existing_manifest = next(
        (
            item.get("history_manifest")
            for item in items
            if len(item.get("history") or []) == len(base_history)
            and item.get("history_manifest") is not None
        ),
        None,
    )
    plan = _plan_witness_history_write(
        base_history,
        existing_manifest,
        doc,
        max_records=max_records,
        timestamp=doc["witnessed_at"],
        signer=resolved_manifest_signer,
    )
    new_history = plan["all_records"]
    anchor_audit_prefix = (
        audit_recorder.prefix_snapshot() if audit_recorder is not None else None
    )
    prepared_anchors = _prepare_witness_anchors(
        anchor_paths,
        new_history,
        doc,
        doc["witnessed_at"],
        signer=resolved_anchor_signer,
        trust_public_keys=anchor_trust_keys,
        revoked_key_ids=revoked_key_ids,
        anchor_bootstrap=anchor_bootstrap,
        audit_prefix=anchor_audit_prefix,
    )
    for item in items:
        out: Path = item["out_dir"]
        seg_dir = out / WITNESS_HISTORY_SEGMENTS_DIR
        backup_paths = [
            out / WITNESS_HISTORY_MANIFEST_NAME,
            out / WITNESS_HISTORY_MANIFEST_SIG_NAME,
            out / WITNESS_HISTORY_NAME,
            out / WITNESS_NAME,
        ]
        backups = {
            path: (path.read_bytes() if path.exists() else None)
            for path in backup_paths
        }
        created_segment_paths: list[Path] = []
        try:
            if plan["segment_files"]:
                seg_dir.mkdir(parents=True, exist_ok=True)
                for meta, seg_data in plan["segment_files"]:
                    target = seg_dir / meta["file"]
                    if target.exists():
                        if target.read_bytes() != seg_data:
                            raise CheckpointError(
                                f"witness history segment conflict: {target}"
                            )
                    else:
                        _atomic_write(target, seg_data)
                        created_segment_paths.append(target)
            if plan["manifest"] is not None:
                _atomic_write(out / WITNESS_HISTORY_MANIFEST_NAME, plan["manifest_data"])
                _atomic_write(
                    out / WITNESS_HISTORY_MANIFEST_SIG_NAME,
                    plan["manifest_sig_data"],
                )
            _atomic_write(out / WITNESS_HISTORY_NAME, plan["active_data"])
            _atomic_write(out / WITNESS_NAME, data)
        except Exception as exc:
            for path, old_bytes in backups.items():
                try:
                    if old_bytes is None:
                        if path.exists():
                            path.unlink()
                    else:
                        _atomic_write(path, old_bytes)
                except OSError:
                    pass
            for path in created_segment_paths:
                try:
                    if path.exists():
                        path.unlink()
                except OSError:
                    pass
            raise CheckpointError(
                f"failed to persist witness attestation ({item['out_dir']}): {exc}"
            ) from exc
        item["history"] = new_history
        item["history_manifest"] = plan["manifest"]
        item["history_manifest_sig"] = plan["manifest_sig"]
        item["witness"] = doc
    _commit_witness_anchors(prepared_anchors)
    manifest = plan["manifest"]
    return {
        "present": True,
        "archive_seq": doc["archive_seq"],
        "entry_hash": doc["entry_hash"],
        "witness_key_id": doc["witness_key_id"],
        "witness_public_key": doc["witness_public_key"],
        "witnessed_at": doc["witnessed_at"],
        "witness_version": doc["witness_version"],
        "witness_seq": doc["witness_seq"],
        "prev_witness_hash": doc["prev_witness_hash"],
        "witness_hash": _witness_record_hash(doc),
        "signer_pin_bundle_bound": doc.get("signer_pin_bundle_seq") is not None,
        "signer_pin_bundle_seq": doc.get("signer_pin_bundle_seq"),
        "signer_pin_bundle_sha256": doc.get("signer_pin_bundle_sha256"),
        "signer_pin_bundle_policy_id": doc.get("signer_pin_bundle_policy_id"),
        "signer_call_audit_prefix_bound": (
            doc.get("signer_call_audit_prefix_records") is not None
        ),
        "signer_call_audit_prefix_records": doc.get(
            "signer_call_audit_prefix_records"
        ),
        "signer_call_audit_prefix_head_hash": doc.get(
            "signer_call_audit_prefix_head_hash"
        ),
        "history_count": len(new_history),
        "history_manifest_present": manifest is not None,
        "history_manifest_signed": plan["manifest_sig"] is not None,
        "history_manifest_signature_key_id": (
            plan["manifest_sig"]["witness_key_id"] if plan["manifest_sig"] else None
        ),
        "history_manifest_sig_sha256": (
            _sha256_hex(plan["manifest_sig_data"]) if plan["manifest_sig_data"] else None
        ),
        "history_segment_count": len(plan["segment_files"]),
        "history_sealed_count": manifest["sealed_count"] if manifest else 0,
        "history_active_count": len(plan["active_records"]),
        "history_rotated_segments": [
            meta["segment_index"] for meta, _ in plan["new_segment_files"]
        ],
        "anchors": [str(path) for path, _ in prepared_anchors],
        "anchors_created": created_anchors,
        "anchor_bootstrap": bool(anchor_bootstrap),
        "anchors_signed": bool(prepared_anchors),
        "anchor_signature_version": (
            ANCHOR_SIGNATURE_VERSION if prepared_anchors else None
        ),
        "anchor_signature_key_id": (
            resolved_anchor_signer["key_id"] if prepared_anchors else None
        ),
        "manifest_signing_key_separated": (
            resolved_manifest_signer["key_id"] != signer["key_id"]
            if plan["manifest"] is not None
            else None
        ),
        "anchor_signing_key_separated": (
            resolved_anchor_signer["key_id"] != signer["key_id"]
            if prepared_anchors
            else None
        ),
        "witness_signer_custody": str(signer.get("custody") or "unknown"),
        "manifest_signer_custody": (
            str(resolved_manifest_signer.get("custody") or "unknown")
            if plan["manifest"] is not None
            else None
        ),
        "anchor_signer_custody": (
            str(resolved_anchor_signer.get("custody") or "unknown")
            if prepared_anchors
            else None
        ),
        "witness_signer_key_pinned": bool(
            (signer_pin_status or {}).get("witness", False)
        ),
        "manifest_signer_key_pinned": (
            bool((signer_pin_status or {}).get("manifest", False))
            if plan["manifest"] is not None
            else None
        ),
        "anchor_signer_key_pinned": (
            bool((signer_pin_status or {}).get("anchor", False))
            if prepared_anchors
            else None
        ),
    }


def store_checkpoint(
    out_dir: str | os.PathLike[str],
    doc: dict[str, Any],
    verification: dict[str, Any],
    *,
    saved_at: str | None = None,
) -> dict[str, Any]:
    """把已验签的检查点写入单个外部只追加归档（兼容旧调用），拒绝回滚/分叉/状态漂移。"""
    if (
        (Path(out_dir) / WITNESS_NAME).exists()
        or (Path(out_dir) / WITNESS_HISTORY_NAME).exists()
        or (Path(out_dir) / WITNESS_HISTORY_MANIFEST_NAME).exists()
        or (Path(out_dir) / WITNESS_HISTORY_MANIFEST_SIG_NAME).exists()
        or (Path(out_dir) / WITNESS_HISTORY_SEGMENTS_DIR).exists()
    ):
        raise CheckpointError(
            "archive has witness attestation; use ingest_checkpoint with witness signing key"
        )
    scan = _scan_archive(out_dir)
    if scan["exists"] and not scan["valid"]:
        raise CheckpointError(
            "archive integrity check failed: " + "; ".join(scan["errors"][:3])
        )
    if scan["rows"]:
        outcome = _evaluate_transition(scan["checkpoints"][-1], doc)
        if outcome == "unchanged":
            last_row = scan["rows"][-1]
            return {
                "status": "unchanged",
                "out_dir": str(Path(out_dir)),
                "archive_seq": last_row["archive_seq"],
                "file": last_row["file"],
                "sha256": last_row["sha256"],
                "entry_hash": last_row["entry_hash"],
                "latest_path": str(Path(out_dir) / LATEST_NAME),
                "saved_at": last_row.get("saved_at"),
                "checkpoint": verification,
            }
    result = _append_doc(out_dir, doc, verification, saved_at=saved_at)
    result["checkpoint"] = verification
    return result


def _select_leader(
    items: list[dict[str, Any]],
    primary: Path,
) -> dict[str, Any]:
    """选出历史最长的归档作为领先副本，并确认其余副本都是它的精确前缀。"""
    max_len = max(len(item["rows"]) for item in items)
    candidates = [item for item in items if len(item["rows"]) == max_len]
    leader = next((item for item in candidates if item["out_dir"] == primary), candidates[0])
    for item in items:
        if item is leader:
            continue
        for row in item["rows"]:
            expected = leader["rows"][row["archive_seq"] - 1]
            mismatch = next(
                (
                    field
                    for field in _MIRROR_COMPARE_FIELDS
                    if row.get(field) != expected.get(field)
                ),
                None,
            )
            if mismatch is not None:
                raise CheckpointError(
                    "archive divergence detected: "
                    f"{item['out_dir']} differs from {leader['out_dir']} "
                    f"at archive_seq {row.get('archive_seq')} ({mismatch})"
                )
    return leader


def _sync_lagging(items: list[dict[str, Any]], leader: dict[str, Any]) -> list[str]:
    """把缺失或落后的副本原子补齐到领先副本历史，返回被修复的目录列表。"""
    repaired: list[str] = []
    for item in items:
        if item is leader:
            continue
        out: Path = item["out_dir"]
        start = len(item["rows"])
        if start == len(leader["rows"]):
            continue
        out.mkdir(parents=True, exist_ok=True)
        index_path = out / INDEX_NAME
        latest_path = out / LATEST_NAME
        for index in range(start, len(leader["rows"])):
            row = leader["rows"][index]
            raw = leader["raw_files"][index]
            if not hmac.compare_digest(_sha256_hex(raw), str(row.get("sha256"))):
                raise CheckpointError(
                    f"archive source snapshot sha256 mismatch: {leader['out_dir']}/{row.get('file')}"
                )
            target = out / str(row["file"])
            old_index_bytes = index_path.read_bytes() if index_path.exists() else b""
            created_target = False
            if target.exists():
                try:
                    existing = target.read_bytes()
                except OSError as exc:
                    raise CheckpointError(
                        f"cannot read existing archive entry {target}: {exc}"
                    ) from exc
                if existing != raw:
                    raise CheckpointError(f"archive mirror entry conflict: {target}")
            else:
                _atomic_write(target, raw)
                created_target = True
            row_bytes = (_canonical_json(row) + "\n").encode("utf-8")
            try:
                _atomic_write(index_path, old_index_bytes + row_bytes)
                _atomic_write(latest_path, raw)
            except Exception as exc:
                try:
                    index_unchanged = (
                        index_path.exists() and index_path.read_bytes() == old_index_bytes
                    ) or (not index_path.exists() and old_index_bytes == b"")
                    if created_target and index_unchanged and target.exists():
                        target.unlink()
                except OSError:
                    pass
                raise CheckpointError(f"failed to sync archive mirror entry: {exc}") from exc
            item["rows"].append(row)
            item["checkpoints"].append(leader["checkpoints"][index])
            item["raw_files"].append(raw)
        repaired.append(str(out))
    return repaired


def ingest_checkpoint(
    out_dir: str | os.PathLike[str],
    doc: dict[str, Any],
    verification: dict[str, Any],
    *,
    mirror_dirs: list[str] | tuple[str, ...] = (),
    saved_at: str | None = None,
    witness_signer: dict[str, Any] | None = None,
    witness_trust_public_keys: list[str] | tuple[str, ...] = (),
    witness_revoked_key_ids: list[str] | tuple[str, ...] = (),
    witness_manifest_signer: dict[str, Any] | None = None,
    witness_manifest_trust_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchor_signer: dict[str, Any] | None = None,
    witness_anchor_trust_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchor_paths: list[str] | tuple[str, ...] = (),
    witness_history_max_records: int = 0,
    witness_anchor_bootstrap: bool = False,
    witness_role_separation_policy: str = "compat",
    witness_key_custody_policy: str = "any",
    witness_key_pin_policy: str = "any",
    witness_signer_pin_public_keys: list[str] | tuple[str, ...] = (),
    witness_manifest_signer_pin_public_keys: list[str] | tuple[str, ...] = (),
    witness_anchor_signer_pin_public_keys: list[str] | tuple[str, ...] = (),
    witness_pin_bundle: dict[str, Any] | None = None,
    witness_signer_call_audit: _SignerCallAuditRecorder | None = None,
) -> dict[str, Any]:
    """将已验签检查点同步写入主归档与全部镜像，拒绝跨副本分叉并修复落后副本。

    配置 witness_signer 时会签发 witness v2，追加/分段 witness_history.jsonl 见证
    历史链，并单调更新外部 --witness-anchor 锚点；写入前先按信任公钥/吊销列表校验
    既有见证与历史链；已有见证归档在未提供 witness_signer 时失败关闭。
    配置的 witness_anchor_paths 默认必须全部已存在，缺失时需显式开启
    witness_anchor_bootstrap 才允许创建新锚点。v0.5.25 起可通过
    witness_manifest_signer / witness_anchor_signer 为清单侧车与外部锚点分别指定
    独立签名密钥，并按角色信任列表校验既有签名。v0.5.26 起可通过
    witness_role_separation_policy="strict" 强制显式三角色私钥、角色信任列表且
    三类签名密钥 key_id 两两不同，否则在任何写入前失败关闭。v0.5.27 可通过
    witness_key_custody_policy="external" 强制所有活动签名角色使用进程外签名器，
    任何角色仍使用进程内私钥文件时在任何写入前失败关闭。v0.5.28 可通过
    witness_key_pin_policy="pinned" 强制所有活动签名角色命中预置钉扎公钥，且
    提供钉扎列表的角色在 any 策略下也会强制校验公钥匹配；不匹配或缺失时在
    任何写入前失败关闭。v0.5.29 支持传入已验签的钉扎策略清单元数据
    witness_pin_bundle，采集摘要原样记录 policy_id / bundle_sha256 / 签名器 /
    有效期窗口与各角色钉扎数量；清单解析与验签由采集器预检完成。
    """
    if not _is_int(witness_history_max_records) or witness_history_max_records < 0:
        raise CheckpointError(
            "witness history max records must be a non-negative integer"
        )
    primary, mirrors = _resolve_archive_dirs(out_dir, mirror_dirs)
    witness_revoked = [
        item for item in witness_revoked_key_ids if isinstance(item, str) and item
    ]
    role_separation_policy = _normalize_role_separation_policy(
        witness_role_separation_policy
    )
    key_custody_policy = _normalize_key_custody_policy(witness_key_custody_policy)
    key_pin_policy = _normalize_key_pin_policy(witness_key_pin_policy)
    witness_signer_pins = _normalize_signer_pin_public_keys(
        witness_signer_pin_public_keys, "witness signer public key"
    )
    manifest_signer_pins = _normalize_signer_pin_public_keys(
        witness_manifest_signer_pin_public_keys,
        "witness manifest signer public key",
    )
    anchor_signer_pins = _normalize_signer_pin_public_keys(
        witness_anchor_signer_pin_public_keys,
        "witness anchor signer public key",
    )
    active_manifest_signer = witness_manifest_signer or witness_signer
    active_anchor_signer = witness_anchor_signer or witness_signer
    anchor_role_signer = (
        active_anchor_signer
        if witness_anchor_paths or witness_anchor_signer is not None
        else None
    )
    if role_separation_policy == "strict":
        if not witness_trust_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness trust public key"
            )
        if not witness_manifest_trust_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness manifest trust "
                "public key"
            )
        if witness_anchor_paths and not witness_anchor_trust_public_keys:
            raise CheckpointError(
                "strict witness role separation requires witness anchor trust "
                "public key when witness anchors are configured"
            )
        if witness_signer is None:
            raise CheckpointError(
                "strict witness role separation requires witness signing key"
            )
        if witness_manifest_signer is None:
            raise CheckpointError(
                "strict witness role separation requires witness manifest signing key"
            )
        if witness_anchor_paths and witness_anchor_signer is None:
            raise CheckpointError(
                "strict witness role separation requires witness anchor signing key "
                "when witness anchors are configured"
            )
    role_separation_errors = _signer_role_separation_errors(
        witness_signer,
        active_manifest_signer if witness_signer is not None else None,
        anchor_role_signer,
    )
    if role_separation_policy == "strict" and role_separation_errors:
        raise CheckpointError(
            "strict witness role separation: " + role_separation_errors[0]
        )
    if key_custody_policy == "external":
        custody_errors = _external_key_custody_errors(
            witness_signer,
            active_manifest_signer if witness_signer is not None else None,
            active_anchor_signer if witness_signer is not None else None,
        )
        if custody_errors:
            raise CheckpointError(
                "external witness key custody requires " + custody_errors[0]
            )
    pin_errors, pin_status = _evaluate_signer_key_pins(
        witness_signer,
        witness_manifest_signer,
        witness_anchor_signer,
        anchor_role_active=bool(
            witness_anchor_paths or witness_anchor_signer is not None
        ),
        witness_pins=witness_signer_pins,
        manifest_pins=manifest_signer_pins,
        anchor_pins=anchor_signer_pins,
        policy=key_pin_policy,
    )
    if pin_errors:
        raise CheckpointError(pin_errors[0])
    if witness_signer is not None and witness_signer.get("key_id") in witness_revoked:
        raise CheckpointError("witness signing key revoked")
    if (
        witness_signer is not None
        and active_manifest_signer is not None
        and active_manifest_signer.get("key_id") in witness_revoked
        and active_manifest_signer.get("key_id") != witness_signer.get("key_id")
    ):
        raise CheckpointError("witness history manifest signing key revoked")
    if (
        witness_signer is not None
        and active_anchor_signer is not None
        and active_anchor_signer.get("key_id") in witness_revoked
        and active_anchor_signer.get("key_id") != witness_signer.get("key_id")
    ):
        raise CheckpointError("witness anchor signing key revoked")
    items: list[dict[str, Any]] = []
    for target in [primary, *mirrors]:
        scan = _scan_archive(target, allow_unsigned_manifest=True)
        if scan["exists"] and not scan["valid"]:
            raise CheckpointError(
                f"archive integrity check failed ({target}): "
                + "; ".join(scan["errors"][:3])
            )
        items.append(
            {
                "out_dir": target,
                "rows": list(scan["rows"]),
                "checkpoints": list(scan["checkpoints"]),
                "raw_files": list(scan["raw_files"]),
                "witness": scan.get("witness"),
                "history": list(scan.get("history") or []),
                "history_manifest": scan.get("history_manifest"),
                "history_manifest_raw": scan.get("history_manifest_raw"),
                "history_manifest_sig": scan.get("history_manifest_sig"),
            }
        )
    any_witness = any(item["witness"] is not None for item in items)
    if any_witness and witness_signer is None:
        raise CheckpointError(
            "archive has witness attestation; witness signing key required"
        )
    if not any_witness and witness_trust_public_keys and witness_signer is None:
        raise CheckpointError("witness attestation missing; witness signing key required")
    if witness_signer is not None:
        trust_keys = [*witness_trust_public_keys, witness_signer["public_key"]]
        manifest_trust_keys = _role_trust_keys(
            witness_manifest_trust_public_keys,
            witness_trust_public_keys,
            signer=active_manifest_signer,
        )
        anchor_trust_keys = _role_trust_keys(
            witness_anchor_trust_public_keys,
            witness_trust_public_keys,
            signer=active_anchor_signer,
        )
        for item in items:
            witness_doc = item["witness"]
            if witness_doc is None:
                continue
            last_row = item["rows"][-1] if item["rows"] else None
            rows_by_seq = {row.get("archive_seq"): row for row in item["rows"]}
            try:
                verify_witness_document(
                    witness_doc,
                    public_keys=trust_keys,
                    revoked_key_ids=witness_revoked,
                    expected_row=last_row,
                )
            except CheckpointError as exc:
                raise CheckpointError(
                    f"witness verification failed ({item['out_dir']}): {exc}"
                ) from exc
            for history_index, record in enumerate(item["history"], start=1):
                try:
                    verify_witness_document(
                        record,
                        public_keys=trust_keys,
                        revoked_key_ids=witness_revoked,
                        expected_row=rows_by_seq.get(record.get("archive_seq")),
                    )
                except CheckpointError as exc:
                    raise CheckpointError(
                        f"witness verification failed ({item['out_dir']}): "
                        f"witness history entry {history_index}: {exc}"
                    ) from exc
            if item.get("history_manifest_sig") is not None:
                try:
                    _verify_history_manifest_signature(
                        item["history_manifest_sig"],
                        item["history_manifest_raw"],
                        public_keys=manifest_trust_keys,
                        revoked_key_ids=witness_revoked,
                    )
                except CheckpointError as exc:
                    raise CheckpointError(
                        f"witness history manifest signature verification failed "
                        f"({item['out_dir']}): {exc}"
                    ) from exc
    if witness_signer is not None and witness_anchor_paths:
        _preflight_witness_anchor_files(
            witness_anchor_paths,
            _resolve_witness_base_history(items),
            witness_public_keys=anchor_trust_keys,
            witness_revoked_key_ids=witness_revoked,
            anchor_bootstrap=witness_anchor_bootstrap,
        )
    leader = _select_leader(items, primary)
    outcome = (
        _evaluate_transition(leader["checkpoints"][-1], doc)
        if leader["rows"]
        else None
    )
    if outcome == "unchanged":
        repaired = _sync_lagging(items, leader)
        primary_item = next(item for item in items if item["out_dir"] == primary)
        last_row = primary_item["rows"][-1]
        status = "repaired" if repaired else "unchanged"
        targets = []
        for item in items:
            row = item["rows"][-1]
            targets.append(
                {
                    "out_dir": str(item["out_dir"]),
                    "status": "repaired"
                    if str(item["out_dir"]) in repaired
                    else "unchanged",
                    "archive_seq": row["archive_seq"],
                    "file": row["file"],
                    "sha256": row["sha256"],
                    "entry_hash": row["entry_hash"],
                }
            )
        result = {
            "status": status,
            "out_dir": str(primary),
            "archive_seq": last_row["archive_seq"],
            "file": last_row["file"],
            "sha256": last_row["sha256"],
            "entry_hash": last_row["entry_hash"],
            "latest_path": str(primary / LATEST_NAME),
            "saved_at": last_row.get("saved_at"),
            "repaired_dirs": repaired,
            "mirror_count": len(mirrors),
            "targets": targets,
            "checkpoint": verification,
            "witness_role_separation_policy": role_separation_policy,
            "witness_role_separation_valid": not role_separation_errors,
            "witness_role_separation_errors": role_separation_errors,
            "witness_key_custody_policy": key_custody_policy,
            "witness_key_pin_policy": key_pin_policy,
            "witness_pin_bundle": dict(witness_pin_bundle)
            if witness_pin_bundle is not None
            else None,
        }
        if witness_signer is not None:
            result["witness"] = _write_witness_for_items(
                items,
                witness_signer,
                anchor_paths=witness_anchor_paths,
                max_records=witness_history_max_records,
                trust_public_keys=witness_trust_public_keys,
                revoked_key_ids=witness_revoked,
                anchor_bootstrap=witness_anchor_bootstrap,
                manifest_signer=active_manifest_signer,
                anchor_signer=active_anchor_signer,
                anchor_trust_public_keys=witness_anchor_trust_public_keys,
                signer_pin_status=pin_status,
                pin_bundle=witness_pin_bundle,
                audit_recorder=witness_signer_call_audit,
            )
        return result

    repaired = _sync_lagging(items, leader)
    timestamp = saved_at or datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    results: list[dict[str, Any]] = []
    for item in items:
        results.append(
            _append_doc(
                item["out_dir"],
                doc,
                verification,
                saved_at=timestamp,
                allow_unsigned_manifest=True,
            )
        )
    for item, result in zip(items, results):
        synthetic_row: dict[str, Any] = {
            "version": ARCHIVE_VERSION,
            "archive_seq": result["archive_seq"],
            "saved_at": timestamp,
            "file": result["file"],
            "sha256": result["sha256"],
            "prev_hash": result["prev_hash"],
            "entry_hash": result["entry_hash"],
        }
        for field in _SUMMARY_FIELDS:
            synthetic_row[field] = doc.get(field)
        item["rows"].append(synthetic_row)
    primary_result = next(
        result
        for item, result in zip(items, results)
        if item["out_dir"] == primary
    )
    summary = dict(primary_result)
    summary["out_dir"] = str(primary)
    summary["latest_path"] = str(primary / LATEST_NAME)
    summary["repaired_dirs"] = repaired
    summary["mirror_count"] = len(mirrors)
    summary["targets"] = [
        {
            "out_dir": str(item["out_dir"]),
            "status": result["status"],
            "archive_seq": result["archive_seq"],
            "file": result["file"],
            "sha256": result["sha256"],
            "entry_hash": result["entry_hash"],
        }
        for item, result in zip(items, results)
    ]
    if witness_signer is not None:
        summary["witness"] = _write_witness_for_items(
            items,
            witness_signer,
            witnessed_at=timestamp,
            anchor_paths=witness_anchor_paths,
            max_records=witness_history_max_records,
            trust_public_keys=witness_trust_public_keys,
            revoked_key_ids=witness_revoked,
            anchor_bootstrap=witness_anchor_bootstrap,
            manifest_signer=active_manifest_signer,
            anchor_signer=active_anchor_signer,
            anchor_trust_public_keys=witness_anchor_trust_public_keys,
            signer_pin_status=pin_status,
            pin_bundle=witness_pin_bundle,
            audit_recorder=witness_signer_call_audit,
        )
    summary["checkpoint"] = verification
    summary["witness_role_separation_policy"] = role_separation_policy
    summary["witness_role_separation_valid"] = not role_separation_errors
    summary["witness_role_separation_errors"] = role_separation_errors
    summary["witness_key_custody_policy"] = key_custody_policy
    summary["witness_key_pin_policy"] = key_pin_policy
    summary["witness_pin_bundle"] = (
        dict(witness_pin_bundle) if witness_pin_bundle is not None else None
    )
    return summary


def _read_trust_inputs(
    args: argparse.Namespace,
) -> tuple[list[str], list[str], Any, str]:
    """读取命令行提供的公钥文件、吊销 key_id 与吊销列表；输入错误抛出 CollectorError。"""
    public_key_texts: list[str] = []
    for key_path in args.public_key or []:
        try:
            text = Path(key_path).read_text(encoding="utf-8")
        except OSError as exc:
            raise CollectorError(f"failed to load public key: {exc}") from exc
        if text.strip():
            public_key_texts.append(text.strip())
    if args.public_key_dir:
        key_dir = Path(args.public_key_dir)
        try:
            if not key_dir.is_dir():
                raise NotADirectoryError(f"not a directory: {key_dir}")
            key_files = sorted(
                path for path in key_dir.iterdir() if path.is_file() and not path.name.startswith(".")
            )
        except OSError as exc:
            raise CollectorError(f"failed to load public key directory: {exc}") from exc
        for key_file in key_files:
            try:
                text = key_file.read_text(encoding="utf-8")
            except OSError as exc:
                raise CollectorError(f"failed to load public key: {exc}") from exc
            if text.strip():
                public_key_texts.append(text.strip())
    revoked_ids: list[str] = []
    for raw_revoked in args.revoked_key_id or []:
        for part in raw_revoked.split(","):
            key_id = part.strip()
            if not key_id:
                continue
            if not _KEY_ID_RE.fullmatch(key_id):
                raise CollectorError(f"invalid revoked key id: {key_id}")
            if key_id not in revoked_ids:
                revoked_ids.append(key_id)
    revocation_list_doc: Any = None
    if args.revocation_list:
        if not args.revocation_public_key:
            raise CollectorError("--revocation-public-key is required with --revocation-list")
        try:
            revocation_list_doc = json.loads(
                Path(args.revocation_list).read_text(encoding="utf-8")
            )
        except (OSError, json.JSONDecodeError) as exc:
            raise CollectorError(f"failed to load revocation list: {exc}") from exc
    revocation_public_text = ""
    if args.revocation_public_key:
        try:
            revocation_public_text = Path(args.revocation_public_key).read_text(
                encoding="utf-8"
            ).strip()
        except OSError as exc:
            raise CollectorError(f"failed to load revocation public key: {exc}") from exc
    return public_key_texts, revoked_ids, revocation_list_doc, revocation_public_text


def _load_witness_public_key_paths(
    paths: list[str] | tuple[str, ...] | None,
    label: str,
) -> list[str]:
    public_key_texts: list[str] = []
    vab = _vab()
    for key_path in paths or []:
        try:
            text = Path(key_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise CollectorError(f"failed to load {label}: {exc}") from exc
        if not text:
            raise CollectorError(f"{label} is empty")
        try:
            vab._load_ed25519_public_key(text)
        except Exception as exc:
            raise CollectorError(f"invalid {label}: {exc}") from exc
        public_key_texts.append(text)
    return public_key_texts


def _load_witness_pin_key_paths(
    paths: list[str] | tuple[str, ...] | None,
    label: str,
) -> list[str]:
    """读取签名器钉扎公钥文件并规范化为 Base64 原始 32 字节（去重）。"""
    pins: list[str] = []
    for key_path in paths or []:
        try:
            text = Path(key_path).read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise CollectorError(f"failed to load {label}: {exc}") from exc
        if not text:
            raise CollectorError(f"{label} is empty")
        try:
            vab = _vab()
            key = vab._load_ed25519_public_key(text)
            public_b64 = str(vab._raw_public_key_b64(key))
        except Exception as exc:
            raise CollectorError(f"invalid {label}: {exc}") from exc
        if public_b64 not in pins:
            pins.append(public_b64)
    return pins


def _parse_witness_revoked_key_ids(args: argparse.Namespace) -> list[str]:
    """解析 --witness-revoked-key-id（逗号分隔可重复）并校验 key_id 格式。"""
    revoked_ids: list[str] = []
    for raw_revoked in getattr(args, "witness_revoked_key_id", None) or []:
        for part in raw_revoked.split(","):
            key_id = part.strip()
            if not key_id:
                continue
            if not _KEY_ID_RE.fullmatch(key_id):
                raise CollectorError(f"invalid witness revoked key id: {key_id}")
            if key_id not in revoked_ids:
                revoked_ids.append(key_id)
    return revoked_ids


def _load_signer_audit_preflight_trust(
    args: argparse.Namespace,
) -> tuple[list[str], list[str], list[str]]:
    """加载启动期绑定预检所需信任公钥与吊销列表，不调用任何外部签名器。"""
    witness_public_keys = _load_witness_public_key_paths(
        getattr(args, "witness_public_key", None),
        "witness public key",
    )
    anchor_public_keys = _load_witness_public_key_paths(
        getattr(args, "witness_anchor_public_key", None),
        "witness anchor public key",
    )
    signing_key_path = str(getattr(args, "witness_signing_key", "") or "").strip()
    witness_signer_command = str(
        getattr(args, "witness_signer_command", "") or ""
    ).strip()
    if signing_key_path and witness_signer_command:
        raise CollectorError(
            "--witness-signing-key and --witness-signer-command are mutually exclusive"
        )
    if signing_key_path:
        local_signer = load_witness_signer(
            signing_key_path,
            str(getattr(args, "witness_key_id", "") or "").strip(),
        )
        if local_signer["public_key"] not in witness_public_keys:
            witness_public_keys.append(local_signer["public_key"])
    revoked_ids = _parse_witness_revoked_key_ids(args)
    return witness_public_keys, anchor_public_keys, revoked_ids


def _read_prior_witness_json(path: Path) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CollectorError(
            f"failed to read prior witness audit binding ({path}): {exc}"
        ) from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CollectorError(
            f"failed to parse prior witness audit binding ({path}): {exc}"
        ) from exc
    if not isinstance(doc, dict):
        raise CollectorError(
            f"prior witness audit binding malformed ({path}): not an object"
        )
    return doc


def _iter_recent_witness_history_docs(out_dir: Path) -> Any:
    """从活动见证历史与封存段逆序产出含审计绑定字段的见证记录。"""

    def _iter_file_reverse(path: Path, label: str) -> Any:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise CollectorError(
                f"failed to read witness history for audit binding ({label}): {exc}"
            ) from exc
        lines = text.splitlines()
        for index in range(len(lines), 0, -1):
            line = lines[index - 1]
            if not any(
                field in line for field in WITNESS_SIGNER_CALL_AUDIT_FIELDS
            ):
                continue
            try:
                doc = json.loads(line)
            except json.JSONDecodeError as exc:
                raise CollectorError(
                    "failed to parse witness history audit binding "
                    f"({label} line {index}): {exc}"
                ) from exc
            yield f"{label} line {index}", doc

    history_path = out_dir / WITNESS_HISTORY_NAME
    if history_path.exists():
        yield from _iter_file_reverse(history_path, str(history_path))
    manifest_path = out_dir / WITNESS_HISTORY_MANIFEST_NAME
    if manifest_path.exists():
        try:
            raw_manifest = manifest_path.read_text(encoding="utf-8")
            manifest = json.loads(raw_manifest)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CollectorError(
                "failed to read witness history manifest for audit binding "
                f"({manifest_path}): {exc}"
            ) from exc
        segments = manifest.get("segments") if isinstance(manifest, dict) else None
        if isinstance(segments, list):
            segments_dir = out_dir / WITNESS_HISTORY_SEGMENTS_DIR
            for segment in reversed(segments):
                if not isinstance(segment, dict):
                    continue
                name = segment.get("file")
                if not isinstance(name, str) or not _HISTORY_SEGMENT_FILE_RE.fullmatch(
                    name
                ):
                    continue
                segment_path = segments_dir / name
                if segment_path.exists():
                    yield from _iter_file_reverse(
                        segment_path, str(segment_path)
                    )


def _load_prior_witness_audit_binding(
    out_dir: Path,
) -> tuple[dict[str, Any], dict[str, Any], str] | None:
    """读取归档当前 witness 或最近带绑定历史记录的审计前缀绑定。"""
    witness_path = out_dir / WITNESS_NAME
    if witness_path.exists():
        doc = _read_prior_witness_json(witness_path)
        try:
            meta = _validate_witness_structure(doc)
        except CheckpointError as exc:
            raise CollectorError(
                f"prior witness invalid for audit binding ({witness_path}): {exc}"
            ) from exc
        prefix = meta.get("signer_call_audit_prefix")
        if prefix is not None:
            return doc, prefix, str(witness_path)
    for label, doc in _iter_recent_witness_history_docs(out_dir):
        try:
            meta = _validate_witness_structure(doc)
        except CheckpointError as exc:
            raise CollectorError(
                f"prior witness history invalid for audit binding ({label}): {exc}"
            ) from exc
        prefix = meta.get("signer_call_audit_prefix")
        if prefix is not None:
            return doc, prefix, label
    return None


def _empty_signer_audit_binding_preflight() -> dict[str, Any]:
    """返回启动期审计绑定预检的空摘要模板。"""
    return {
        "checked": False,
        "bindings_checked": 0,
        "sources": [],
        "candidates": [],
        "consistency": {
            "witness_present": 0,
            "witness_verified": 0,
            "witness_legacy_unbound": 0,
            "witness_missing": 0,
            "anchor_present": 0,
            "anchor_verified": 0,
            "anchor_legacy_unbound": 0,
            "anchor_missing": 0,
            "witness_bindings_consistent": True,
            "anchor_bindings_consistent": True,
            "binding_presence_consistent": True,
            "anchor_witness_state_checked": 0,
            "anchor_witness_state_consistent": True,
        },
    }


def _preflight_existing_signer_audit_bindings(
    *,
    audit: _SignerCallAuditRecorder,
    archive_dirs: list[Path] | tuple[Path, ...],
    anchor_paths: list[str] | tuple[str, ...],
    witness_public_keys: list[str],
    witness_revoked_key_ids: list[str],
    anchor_public_keys: list[str],
) -> dict[str, Any]:
    """启动期交叉校验既有 witness/锚点签名绑定与当前审计日志前缀，零写入零调用。"""
    report = _empty_signer_audit_binding_preflight()
    sources: list[dict[str, Any]] = report["sources"]
    candidates: list[dict[str, Any]] = report["candidates"]
    consistency: dict[str, Any] = report["consistency"]
    anchor_trust_keys = _role_trust_keys(
        anchor_public_keys, witness_public_keys
    )
    primary_candidate: dict[str, Any] | None = None
    witness_states: list[
        tuple[str, tuple[int, str, int, str, str]]
    ] = []
    verified_anchor_states: list[
        tuple[str, tuple[int, str, int, str, str]]
    ] = []
    for index, out_dir in enumerate(archive_dirs):
        role = "primary" if index == 0 else "mirror"
        out_path = Path(out_dir)
        candidate = _load_prior_witness_audit_binding(out_path)
        if candidate is None:
            if not out_path.exists():
                status = "missing_archive"
                reason = "archive directory not found"
                consistency["witness_missing"] += 1
            elif not out_path.is_dir():
                status = "missing_archive"
                reason = "archive path is not a directory"
                consistency["witness_missing"] += 1
            elif (out_path / WITNESS_NAME).exists():
                status = "legacy_unbound"
                reason = "no signer call audit binding in witness or history"
                consistency["witness_present"] += 1
                consistency["witness_legacy_unbound"] += 1
            else:
                status = "missing_witness"
                reason = "archive directory exists but witness.json is missing"
                consistency["witness_present"] += 1
            entry = {
                "kind": "witness",
                "role": role,
                "path": str(out_path),
                "status": status,
                "reason": reason,
                "records": None,
                "head_hash": None,
                "binding_source": None,
            }
            candidates.append(entry)
            if index == 0:
                primary_candidate = entry
            continue
        doc, prefix, label = candidate
        if not witness_public_keys:
            raise CollectorError(
                "prior witness signer call audit binding requires trusted "
                f"witness public key ({label})"
            )
        try:
            verify_witness_document(
                doc,
                public_keys=witness_public_keys,
                revoked_key_ids=witness_revoked_key_ids,
            )
        except CheckpointError as exc:
            raise CollectorError(
                "prior witness signer call audit binding verification failed "
                f"({label}): {exc}"
            ) from exc
        checked = audit.verify_existing_binding(
            prefix, source=f"witness {label}"
        )
        entry = {
            "kind": "witness",
            "role": role,
            "path": str(out_path),
            "status": "verified",
            "reason": None,
            "records": checked["records"],
            "head_hash": checked["head_hash"],
            "binding_source": label,
        }
        candidates.append(entry)
        consistency["witness_present"] += 1
        consistency["witness_verified"] += 1
        witness_meta = _validate_witness_structure(doc)
        if "witness_seq" in witness_meta:
            witness_states.append(
                (
                    str(out_path),
                    (
                        witness_meta["witness_seq"],
                        _witness_record_hash(doc),
                        witness_meta["archive_seq"],
                        witness_meta["entry_hash"],
                        witness_meta["witnessed_at"],
                    ),
                )
            )
        if index == 0:
            primary_candidate = entry
        sources.append(
            {
                "source": "witness",
                "path": label,
                "records": checked["records"],
                "head_hash": checked["head_hash"],
            }
        )
    for raw in anchor_paths:
        path = Path(raw)
        if not path.exists():
            candidates.append(
                {
                    "kind": "witness_anchor",
                    "role": "anchor",
                    "path": str(path),
                    "status": "missing_anchor",
                    "reason": "anchor file not found",
                    "records": None,
                    "head_hash": None,
                    "binding_source": None,
                }
            )
            consistency["anchor_missing"] += 1
            continue
        try:
            existing = _read_existing_witness_anchor(path)
        except CheckpointError as exc:
            raise CollectorError(
                "prior witness anchor invalid for signer call audit binding "
                f"({path}): {exc}"
            ) from exc
        prefix = _witness_signer_call_audit_from_doc(existing, "witness anchor")
        if prefix is None:
            candidates.append(
                {
                    "kind": "witness_anchor",
                    "role": "anchor",
                    "path": str(path),
                    "status": "legacy_unbound",
                    "reason": "anchor does not contain signer call audit binding",
                    "records": None,
                    "head_hash": None,
                    "binding_source": None,
                }
            )
            consistency["anchor_present"] += 1
            consistency["anchor_legacy_unbound"] += 1
            continue
        if not anchor_trust_keys:
            raise CollectorError(
                "prior witness anchor signer call audit binding requires "
                f"trusted anchor/witness public key ({path})"
            )
        try:
            verified = _verify_existing_witness_anchor_signature(
                existing,
                public_keys=anchor_trust_keys,
                revoked_key_ids=witness_revoked_key_ids,
            )
        except CheckpointError as exc:
            raise CollectorError(
                "prior witness anchor signer call audit binding verification "
                f"failed ({path}): {exc}"
            ) from exc
        if verified is None:
            raise CollectorError(
                "prior witness anchor signer call audit binding is unsigned "
                f"({path})"
            )
        checked = audit.verify_existing_binding(
            prefix, source=f"witness anchor {path}"
        )
        candidates.append(
            {
                "kind": "witness_anchor",
                "role": "anchor",
                "path": str(path),
                "status": "verified",
                "reason": None,
                "records": checked["records"],
                "head_hash": checked["head_hash"],
                "binding_source": str(path),
            }
        )
        consistency["anchor_present"] += 1
        consistency["anchor_verified"] += 1
        anchor_meta = _validate_witness_anchor_structure(existing)
        verified_anchor_states.append(
            (
                str(path),
                (
                    anchor_meta["witness_seq"],
                    anchor_meta["witness_hash"],
                    anchor_meta["archive_seq"],
                    anchor_meta["entry_hash"],
                    anchor_meta["updated_at"],
                ),
            )
        )
        sources.append(
            {
                "source": "witness_anchor",
                "path": str(path),
                "records": checked["records"],
                "head_hash": checked["head_hash"],
            }
        )
    verified_candidates = [
        entry for entry in candidates if entry["status"] == "verified"
    ]
    unbound_present = [
        entry
        for entry in candidates
        if entry["status"] in ("legacy_unbound", "missing_witness")
    ]
    if verified_candidates:
        if primary_candidate is not None and primary_candidate["status"] in (
            "missing_archive",
            "missing_witness",
        ):
            raise CollectorError(
                "signer call audit binding presence mismatch: primary archive "
                f"{primary_candidate['path']} is {primary_candidate['status']} "
                f"while {verified_candidates[0]['path']} has a signed binding"
            )
        if unbound_present:
            unbound = unbound_present[0]
            raise CollectorError(
                "signer call audit binding presence mismatch: "
                f"{unbound['kind']} {unbound['path']} is {unbound['status']} "
                f"({unbound['reason']}) while {verified_candidates[0]['path']} "
                "has a signed binding"
            )
    for kind, key_label in (
        ("witness", "witness archive"),
        ("witness_anchor", "witness anchor"),
    ):
        verified_kind = [
            entry
            for entry in verified_candidates
            if entry["kind"] == kind
        ]
        if len(verified_kind) < 2:
            continue
        first = verified_kind[0]
        for entry in verified_kind[1:]:
            if (
                entry["records"] != first["records"]
                or entry["head_hash"] != first["head_hash"]
            ):
                consistency[
                    "witness_bindings_consistent"
                    if kind == "witness"
                    else "anchor_bindings_consistent"
                ] = False
                raise CollectorError(
                    f"{key_label} audit binding divergence: {entry['path']} "
                    f"binds {entry['records']} records {entry['head_hash']} "
                    f"but {first['path']} binds {first['records']} records "
                    f"{first['head_hash']}"
                )
    if witness_states and verified_anchor_states:
        field_names = (
            "witness_seq",
            "witness_hash",
            "archive_seq",
            "entry_hash",
            "witnessed_at",
        )
        for anchor_path, anchor_state in verified_anchor_states:
            consistency["anchor_witness_state_checked"] += 1
            for witness_path, witness_state in witness_states:
                mismatched = [
                    name
                    for name, left, right in zip(
                        field_names, anchor_state, witness_state
                    )
                    if left != right
                ]
                if not mismatched:
                    continue
                consistency["anchor_witness_state_consistent"] = False
                raise CollectorError(
                    "witness anchor state mismatch: "
                    f"{anchor_path} witness_seq {anchor_state[0]} "
                    f"witness_hash {anchor_state[1]} does not match witness "
                    f"{witness_path} witness_seq {witness_state[0]} "
                    f"witness_hash {witness_state[1]} "
                    f"(fields: {', '.join(mismatched)})"
                )
    report["checked"] = bool(sources)
    report["bindings_checked"] = len(sources)
    return report


def _read_witness_inputs(
    args: argparse.Namespace,
    audit: _SignerCallAuditRecorder | None = None,
) -> tuple[
    dict[str, Any] | None,
    list[str],
    list[str],
    dict[str, Any] | None,
    list[str],
    dict[str, Any] | None,
    list[str],
    list[str],
    list[str],
    list[str],
]:
    """读取 witness / 清单 / 锚点角色签名私钥、对应信任公钥与吊销 key_id。"""
    public_key_texts = _load_witness_public_key_paths(
        getattr(args, "witness_public_key", None),
        "witness public key",
    )
    witness_signer_pins = _load_witness_pin_key_paths(
        getattr(args, "witness_signer_public_key", None),
        "witness signer public key",
    )
    manifest_public_keys = _load_witness_public_key_paths(
        getattr(args, "witness_manifest_public_key", None),
        "witness manifest public key",
    )
    manifest_signer_pins = _load_witness_pin_key_paths(
        getattr(args, "witness_manifest_signer_public_key", None),
        "witness manifest signer public key",
    )
    anchor_public_keys = _load_witness_public_key_paths(
        getattr(args, "witness_anchor_public_key", None),
        "witness anchor public key",
    )
    anchor_signer_pins = _load_witness_pin_key_paths(
        getattr(args, "witness_anchor_signer_public_key", None),
        "witness anchor signer public key",
    )
    signer: dict[str, Any] | None = None
    manifest_signer: dict[str, Any] | None = None
    anchor_signer: dict[str, Any] | None = None
    signing_key_path = str(getattr(args, "witness_signing_key", "") or "").strip()
    witness_signer_command = str(
        getattr(args, "witness_signer_command", "") or ""
    ).strip()
    witness_key_id = str(getattr(args, "witness_key_id", "") or "").strip()
    if signing_key_path and witness_signer_command:
        raise CollectorError(
            "--witness-signing-key and --witness-signer-command are mutually exclusive"
        )
    if signing_key_path:
        signer = load_witness_signer(signing_key_path, witness_key_id)
        if signer["public_key"] not in public_key_texts:
            public_key_texts.append(signer["public_key"])
    elif witness_signer_command:
        signer = load_external_witness_signer(
            witness_signer_command,
            "external witness signer",
            witness_key_id,
            audit=audit,
            role="witness",
        )
        if signer["public_key"] not in public_key_texts:
            public_key_texts.append(signer["public_key"])
    elif witness_key_id:
        raise CollectorError(
            "--witness-key-id requires --witness-signing-key or --witness-signer-command"
        )
    manifest_key_path = str(
        getattr(args, "witness_manifest_signing_key", "") or ""
    ).strip()
    manifest_signer_command = str(
        getattr(args, "witness_manifest_signer_command", "") or ""
    ).strip()
    if manifest_key_path and manifest_signer_command:
        raise CollectorError(
            "--witness-manifest-signing-key and --witness-manifest-signer-command "
            "are mutually exclusive"
        )
    if manifest_key_path:
        if signer is None:
            raise CollectorError(
                "--witness-manifest-signing-key requires --witness-signing-key "
                "or --witness-signer-command"
            )
        manifest_signer = load_witness_signer(manifest_key_path)
    elif manifest_signer_command:
        if signer is None:
            raise CollectorError(
                "--witness-manifest-signer-command requires --witness-signing-key "
                "or --witness-signer-command"
            )
        manifest_signer = load_external_witness_signer(
            manifest_signer_command,
            "external witness manifest signer",
            audit=audit,
            role="manifest",
        )
    anchor_key_path = str(
        getattr(args, "witness_anchor_signing_key", "") or ""
    ).strip()
    anchor_signer_command = str(
        getattr(args, "witness_anchor_signer_command", "") or ""
    ).strip()
    if anchor_key_path and anchor_signer_command:
        raise CollectorError(
            "--witness-anchor-signing-key and --witness-anchor-signer-command "
            "are mutually exclusive"
        )
    if anchor_key_path:
        if signer is None:
            raise CollectorError(
                "--witness-anchor-signing-key requires --witness-signing-key "
                "or --witness-signer-command"
            )
        anchor_signer = load_witness_signer(anchor_key_path)
    elif anchor_signer_command:
        if signer is None:
            raise CollectorError(
                "--witness-anchor-signer-command requires --witness-signing-key "
                "or --witness-signer-command"
            )
        anchor_signer = load_external_witness_signer(
            anchor_signer_command,
            "external witness anchor signer",
            audit=audit,
            role="anchor",
        )
    revoked_ids = _parse_witness_revoked_key_ids(args)
    return (
        signer,
        public_key_texts,
        revoked_ids,
        manifest_signer,
        manifest_public_keys,
        anchor_signer,
        anchor_public_keys,
        witness_signer_pins,
        manifest_signer_pins,
        anchor_signer_pins,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="拉取 FramePilot 审计链头检查点，验签后写入外部防回滚归档",
    )
    parser.add_argument(
        "--url",
        default=os.getenv("AUDIT_URL", "http://127.0.0.1:8000"),
        help="FramePilot API 根地址（或完整 /api/v1/audit/checkpoint 地址）",
    )
    parser.add_argument(
        "--api-key",
        default=os.getenv("AUDIT_API_KEY", "") or os.getenv("API_KEY", ""),
        help="X-API-Key；省略时依次读取 AUDIT_API_KEY、API_KEY 环境变量",
    )
    parser.add_argument("--out-dir", required=True, help="外部留存的检查点主归档目录")
    parser.add_argument(
        "--mirror-dir",
        action="append",
        default=[],
        help="额外镜像归档目录；可重复指定，与 --out-dir 保持同一历史并互校验一致性",
    )
    parser.add_argument(
        "--verify-only",
        action="store_true",
        help="不拉取，只校验既有归档结构与（按信任配置）全部检查点签名",
    )
    parser.add_argument("--timeout", type=float, default=15.0, help="请求超时秒数")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="HTTPS 不校验服务端证书（仅本地自签测试环境）",
    )
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help="允许并归档未签名检查点；默认要求 Ed25519 或 HMAC 签名",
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
        help="Ed25519 公钥文件路径（PEM 或 base64 原始 32 字节）；可重复指定多个（轮换）",
    )
    parser.add_argument(
        "--public-key-dir",
        default="",
        help="可信 Ed25519 公钥目录（读取其中全部非隐藏文件）",
    )
    parser.add_argument(
        "--revoked-key-id",
        action="append",
        default=[],
        help="已吊销的 Ed25519 key_id；可重复或逗号分隔",
    )
    parser.add_argument(
        "--revocation-list",
        default="",
        help="带 Ed25519 签名的吊销列表 JSON 文件路径；需同时提供 --revocation-public-key",
    )
    parser.add_argument(
        "--revocation-public-key",
        default="",
        help="吊销列表签发方 Ed25519 公钥文件路径",
    )
    parser.add_argument(
        "--witness-signing-key",
        default=os.getenv("AUDIT_WITNESS_SIGNING_KEY_PATH", ""),
        help=(
            "采集器独立 Ed25519 见证私钥文件路径（PEM 或 base64(PEM)）；配置后为当前"
            "归档头签发 witness.json（省略时读取 AUDIT_WITNESS_SIGNING_KEY_PATH）"
        ),
    )
    parser.add_argument(
        "--witness-signer-command",
        default=os.getenv("AUDIT_WITNESS_SIGNER_COMMAND", ""),
        help=(
            "进程外 Ed25519 见证签名器命令（不与 shell 解释，按参数列表执行；通过 "
            "stdin/stdout JSON 协议 describe/sign）；与 --witness-signing-key 互斥，"
            "省略时读取 AUDIT_WITNESS_SIGNER_COMMAND"
        ),
    )
    parser.add_argument(
        "--witness-key-id",
        default="",
        help="可选见证 key_id 标签；省略时由见证公钥派生成 ed25519:<sha256前16位>",
    )
    parser.add_argument(
        "--witness-manifest-signing-key",
        default=os.getenv("AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH", ""),
        help=(
            "可选的清单侧车独立 Ed25519 私钥路径；省略时复用 --witness-signing-key；"
            "配置后需同时提供 --witness-signing-key（省略时读取 "
            "AUDIT_WITNESS_MANIFEST_SIGNING_KEY_PATH）"
        ),
    )
    parser.add_argument(
        "--witness-manifest-signer-command",
        default=os.getenv("AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND", ""),
        help=(
            "可选的清单侧车独立外部签名器命令；与 --witness-manifest-signing-key "
            "互斥，配置后需同时提供 witness 私钥或 witness 外部签名器（省略时读取 "
            "AUDIT_WITNESS_MANIFEST_SIGNER_COMMAND）"
        ),
    )
    parser.add_argument(
        "--witness-anchor-signing-key",
        default=os.getenv("AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH", ""),
        help=(
            "可选的外部锚点独立 Ed25519 私钥路径；省略时复用 --witness-signing-key；"
            "配置后需同时提供 --witness-signing-key（省略时读取 "
            "AUDIT_WITNESS_ANCHOR_SIGNING_KEY_PATH）"
        ),
    )
    parser.add_argument(
        "--witness-anchor-signer-command",
        default=os.getenv("AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND", ""),
        help=(
            "可选的外部锚点独立签名器命令；与 --witness-anchor-signing-key 互斥，"
            "配置后需同时提供 witness 私钥或 witness 外部签名器（省略时读取 "
            "AUDIT_WITNESS_ANCHOR_SIGNER_COMMAND）"
        ),
    )
    parser.add_argument(
        "--witness-signer-audit-log",
        default=os.getenv("AUDIT_WITNESS_SIGNER_AUDIT_LOG", ""),
        help=(
            "外部签名器调用审计 JSONL 日志路径（仅记录角色、操作、结果、耗时、key_id 与"
            "可执行文件名，不记录 payload/签名/私钥）；为空时禁用落盘（默认读取 "
            "AUDIT_WITNESS_SIGNER_AUDIT_LOG）"
        ),
    )
    parser.add_argument(
        "--witness-signer-audit-preflight-record",
        default=os.getenv("AUDIT_WITNESS_SIGNER_AUDIT_PREFLIGHT_RECORD", ""),
        help=(
            "可选：采集成功后原子写出启动期绑定预检记录 JSON 的路径（含 summary 与"
            "summary_sha256；预检失败保持零写入，--verify-only 忽略；默认读取 "
            "AUDIT_WITNESS_SIGNER_AUDIT_PREFLIGHT_RECORD）"
        ),
    )
    parser.add_argument(
        "--witness-signer-max-calls",
        default=os.getenv("AUDIT_WITNESS_SIGNER_MAX_CALLS", "0"),
        help=(
            "单次采集允许的外部签名器子进程调用次数上限（含 describe/sign；0 表示不限制，"
            "超限时退出码 2 且不发起被拒调用；默认读取 "
            "AUDIT_WITNESS_SIGNER_MAX_CALLS）"
        ),
    )
    parser.add_argument(
        "--witness-public-key",
        action="append",
        default=[],
        help="可信见证 Ed25519 公钥文件路径；可重复指定多个（轮换/旧见证校验）",
    )
    parser.add_argument(
        "--witness-manifest-public-key",
        action="append",
        default=[],
        help=(
            "清单侧车专用可信 Ed25519 公钥文件路径；可重复指定。提供后仅该列表（及当前"
            "清单签名密钥）用于清单侧车验签；省略时回退 --witness-public-key"
        ),
    )
    parser.add_argument(
        "--witness-anchor-public-key",
        action="append",
        default=[],
        help=(
            "外部锚点专用可信 Ed25519 公钥文件路径；可重复指定。提供后仅该列表（及当前"
            "锚点签名密钥）用于锚点验签；省略时回退 --witness-public-key"
        ),
    )
    parser.add_argument(
        "--witness-signer-public-key",
        action="append",
        default=[],
        help=(
            "witness 活动签名器允许的 Ed25519 钉扎公钥文件路径（PEM 或 Base64 原始"
            "32 字节）；可重复指定以覆盖轮换窗口。提供后当前 witness 签名器公钥必须"
            "命中该列表"
        ),
    )
    parser.add_argument(
        "--witness-manifest-signer-public-key",
        action="append",
        default=[],
        help=(
            "清单侧车独立签名器允许的 Ed25519 钉扎公钥文件路径；可重复指定。与共享"
            "witness 密钥同公钥时可省略并回退 --witness-signer-public-key"
        ),
    )
    parser.add_argument(
        "--witness-anchor-signer-public-key",
        action="append",
        default=[],
        help=(
            "外部锚点独立签名器允许的 Ed25519 钉扎公钥文件路径；可重复指定。与共享"
            "witness 密钥同公钥时可省略并回退 --witness-signer-public-key"
        ),
    )
    parser.add_argument(
        "--witness-revoked-key-id",
        action="append",
        default=[],
        help="已吊销的见证 Ed25519 key_id；可重复或逗号分隔",
    )
    parser.add_argument(
        "--witness-anchor",
        action="append",
        default=[],
        help=(
            "外部见证历史锚点 JSON 文件路径；可重复指定。写入时单调更新并拒绝回滚，"
            "verify-only 时作为历史下界检出归档整体回滚；默认锚点文件缺失即失败关闭"
        ),
    )
    parser.add_argument(
        "--witness-anchor-bootstrap",
        action="store_true",
        help=(
            "显式允许创建不存在的 --witness-anchor 锚点文件；仅用于首次初始化或"
            "已确认需要重建锚点，已有锚点仍严格验签与一致性校验"
        ),
    )
    parser.add_argument(
        "--witness-role-separation-policy",
        choices=ROLE_SEPARATION_POLICIES,
        default="compat",
        help=(
            "角色分离策略：compat（默认，兼容共享见证密钥回退）或 strict（写入要求"
            "显式三角色独立私钥与角色信任公钥且 key_id 两两不同；verify-only 要求"
            "显式角色信任公钥且归档三类签名密钥两两不同）"
        ),
    )
    parser.add_argument(
        "--witness-key-custody-policy",
        choices=KEY_CUSTODY_POLICIES,
        default="any",
        help=(
            "签名密钥托管策略：any（默认，允许进程内私钥文件或外部签名器）或 "
            "external（写入路径所有活动签名角色必须使用外部签名器，否则预检退出码 2 "
            "且零写入；verify-only 不涉及签名，忽略本策略）"
        ),
    )
    parser.add_argument(
        "--witness-key-pin-policy",
        choices=KEY_PIN_POLICIES,
        default=None,
        help=(
            "签名器公钥钉扎策略：省略时默认 any（提供某角色钉扎公钥时仍强制匹配）；"
            "pinned 要求写入路径全部活动签名角色均有钉扎公钥且匹配；提供签名钉扎"
            "清单时以清单内 key_pin_policy 为准，显式指定且冲突则预检退出码 2 且"
            "零写入；verify-only 忽略本策略"
        ),
    )
    parser.add_argument(
        "--witness-signer-pin-file",
        default=os.getenv("AUDIT_WITNESS_SIGNER_PIN_FILE", ""),
        help=(
            "版本化签名钉扎策略清单 JSON 文件路径（pinned-signers.json），包含"
            "policy_id、策略、UTC 有效期窗口、三角色钉扎公钥与 Ed25519 签名；"
            "引号内清单须通过 --witness-signer-pin-trust-public-key 验签且在有效期"
            "窗口内，否则预检退出码 2 且零写入；verify-only 不加载清单"
        ),
    )
    parser.add_argument(
        "--witness-signer-pin-trust-public-key",
        action="append",
        default=[],
        help=(
            "信任的钉扎清单签名者 Ed25519 公钥文件（PEM 或 Base64 原始公钥，可重复"
            "以支持清单签名密钥轮换）；仅在提供 --witness-signer-pin-file 时必需"
        ),
    )
    parser.add_argument(
        "--witness-signer-pin-state",
        default=os.getenv("AUDIT_WITNESS_SIGNER_PIN_STATE", ""),
        help=(
            "钉扎清单单调序号防重放状态文件；默认写入 <out-dir>/signer_pin_state.json。"
            "成功采集后原子记录已接受 bundle_seq 与 bundle_sha256；低于已接受序号报"
            "replay detected，同序号但内容不同报 sequence divergence，预检退出码 2"
            "且零写入；verify-only 不读取状态"
        ),
    )
    parser.add_argument(
        "--witness-signer-pin-state-lock-timeout",
        default=os.getenv("AUDIT_WITNESS_SIGNER_PIN_STATE_LOCK_TIMEOUT", "30"),
        help=(
            "等待钉扎清单防重放状态跨进程锁的最长秒数（默认 30，须为非负有限数）；"
            "锁文件为 <state>.lock 并在释放后保留；超时退出码 2 且不拉取不写归档；"
            "verify-only 不涉及文件锁"
        ),
    )
    parser.add_argument(
        "--witness-history-max-records",
        type=int,
        default=0,
        help=(
            "witness 历史分段阈值：活动历史超过该条数时封存较早记录到不可变段文件并"
            "更新 manifest；0 表示禁用分段（保持单文件兼容），负数为非法输入"
        ),
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    binding_preflight: dict[str, Any] = _empty_signer_audit_binding_preflight()
    try:
        out_dir, mirrors = _resolve_archive_dirs(args.out_dir, args.mirror_dir)
        public_keys, revoked_ids, revocation_list, revocation_public = _read_trust_inputs(args)
        witness_signer_max_calls = _parse_signer_max_calls(
            getattr(args, "witness_signer_max_calls", 0)
        )
        witness_signer_audit_log = str(
            getattr(args, "witness_signer_audit_log", "") or ""
        ).strip()
        signer_audit = _SignerCallAuditRecorder(
            log_path=witness_signer_audit_log,
            max_calls=witness_signer_max_calls,
            validate_existing=not args.verify_only,
        )
        witness_anchor_paths = [
            str(raw) for raw in (getattr(args, "witness_anchor", None) or [])
        ]
        if any(not path.strip() for path in witness_anchor_paths):
            raise CollectorError("witness anchor path empty")
        if not args.verify_only:
            preflight_witness_keys, preflight_anchor_keys, preflight_revoked = (
                _load_signer_audit_preflight_trust(args)
            )
            binding_preflight = _preflight_existing_signer_audit_bindings(
                audit=signer_audit,
                archive_dirs=[out_dir, *mirrors],
                anchor_paths=witness_anchor_paths,
                witness_public_keys=preflight_witness_keys,
                witness_revoked_key_ids=preflight_revoked,
                anchor_public_keys=preflight_anchor_keys,
            )
        (
            witness_signer,
            witness_public_keys,
            witness_revoked_ids,
            manifest_signer,
            manifest_public_keys,
            anchor_signer,
            anchor_public_keys,
            witness_signer_pins,
            manifest_signer_pins,
            anchor_signer_pins,
        ) = _read_witness_inputs(args, audit=signer_audit)
        witness_anchor_bootstrap = bool(
            getattr(args, "witness_anchor_bootstrap", False)
        )
        witness_history_max_records = getattr(
            args, "witness_history_max_records", 0
        )
        if witness_history_max_records < 0:
            raise CollectorError(
                "--witness-history-max-records must be a non-negative integer"
            )
        role_separation_policy = str(
            getattr(args, "witness_role_separation_policy", "compat") or "compat"
        ).strip().lower()
        if role_separation_policy not in ROLE_SEPARATION_POLICIES:
            raise CollectorError(
                "unsupported --witness-role-separation-policy: "
                f"{role_separation_policy}"
            )
        key_custody_policy = str(
            getattr(args, "witness_key_custody_policy", "any") or "any"
        ).strip().lower()
        if key_custody_policy not in KEY_CUSTODY_POLICIES:
            raise CollectorError(
                "unsupported --witness-key-custody-policy: "
                f"{key_custody_policy}"
            )
        raw_pin_policy = getattr(args, "witness_key_pin_policy", None)
        cli_pin_policy: str | None = None
        if raw_pin_policy not in (None, ""):
            cli_pin_policy = str(raw_pin_policy).strip().lower()
            if cli_pin_policy not in KEY_PIN_POLICIES:
                raise CollectorError(
                    "unsupported --witness-key-pin-policy: "
                    f"{cli_pin_policy}"
                )
        key_pin_policy = cli_pin_policy or "any"
        raw_lock_timeout = getattr(
            args, "witness_signer_pin_state_lock_timeout", SIGNER_PIN_STATE_LOCK_TIMEOUT
        )
        try:
            pin_state_lock_timeout = (
                SIGNER_PIN_STATE_LOCK_TIMEOUT
                if raw_lock_timeout in (None, "")
                else float(str(raw_lock_timeout).strip())
            )
        except ValueError as exc:
            raise CollectorError(
                "--witness-signer-pin-state-lock-timeout must be a non-negative number"
            ) from exc
        if (
            not math.isfinite(pin_state_lock_timeout)
            or pin_state_lock_timeout < 0
        ):
            raise CollectorError(
                "--witness-signer-pin-state-lock-timeout must be a non-negative number"
            )
        pin_bundle_meta: dict[str, Any] | None = None
        pin_state_path: Path | None = None
        pin_state_status: str | None = None
        pin_state_lock: dict[str, Any] | None = None
        pin_witness_binding: dict[str, Any] | None = None
        pin_witness_binding_status: str | None = None
        pin_file = str(
            getattr(args, "witness_signer_pin_file", "") or ""
        ).strip()
        if not args.verify_only and pin_file:
            pin_trust_keys = _load_witness_pin_key_paths(
                getattr(args, "witness_signer_pin_trust_public_key", None),
                "pin bundle trust public key",
            )
            try:
                bundle_info = _load_signer_pin_bundle(
                    pin_file,
                    trust_public_keys=pin_trust_keys,
                )
            except CheckpointError as exc:
                raise CollectorError(str(exc)) from exc
            bundle_policy = str(bundle_info["key_pin_policy"])
            if cli_pin_policy is not None and cli_pin_policy != bundle_policy:
                raise CollectorError(
                    f"pin bundle key_pin_policy {bundle_policy} conflicts with "
                    f"--witness-key-pin-policy {cli_pin_policy}"
                )
            key_pin_policy = bundle_policy
            bundle_pins = bundle_info["pins"]
            witness_signer_pins = _merge_signer_pin_lists(
                bundle_pins["witness"], witness_signer_pins
            )
            manifest_signer_pins = _merge_signer_pin_lists(
                bundle_pins["manifest"], manifest_signer_pins
            )
            anchor_signer_pins = _merge_signer_pin_lists(
                bundle_pins["anchor"], anchor_signer_pins
            )
            pin_bundle_meta = bundle_info["meta"]
            raw_state_path = str(
                getattr(args, "witness_signer_pin_state", "") or ""
            ).strip()
            pin_state_path = (
                Path(raw_state_path)
                if raw_state_path
                else out_dir / SIGNER_PIN_STATE_FILENAME
            )
            try:
                previous_pin_state = _load_signer_pin_state(pin_state_path)
                pin_state_status = _evaluate_pin_bundle_replay(
                    pin_bundle_meta, previous_pin_state
                )
            except CheckpointError as exc:
                raise CollectorError(str(exc)) from exc
        if role_separation_policy == "strict":
            if not (getattr(args, "witness_public_key", None) or []):
                raise CollectorError(
                    "--witness-role-separation-policy strict requires --witness-public-key"
                )
            if not manifest_public_keys:
                raise CollectorError(
                    "--witness-role-separation-policy strict requires "
                    "--witness-manifest-public-key"
                )
            if witness_anchor_paths and not anchor_public_keys:
                raise CollectorError(
                    "--witness-role-separation-policy strict requires "
                    "--witness-anchor-public-key with --witness-anchor"
                )
            if not args.verify_only:
                if witness_signer is None:
                    raise CollectorError(
                        "--witness-role-separation-policy strict requires "
                        "--witness-signing-key or --witness-signer-command"
                    )
                if manifest_signer is None:
                    raise CollectorError(
                        "--witness-role-separation-policy strict requires "
                        "--witness-manifest-signing-key or "
                        "--witness-manifest-signer-command"
                    )
                if witness_anchor_paths and anchor_signer is None:
                    raise CollectorError(
                        "--witness-role-separation-policy strict requires "
                        "--witness-anchor-signing-key with --witness-anchor or "
                        "--witness-anchor-signer-command"
                    )
                role_errors = _signer_role_separation_errors(
                    witness_signer,
                    manifest_signer,
                    anchor_signer
                    if witness_anchor_paths or anchor_signer is not None
                    else None,
                )
                if role_errors:
                    raise CollectorError(
                        "--witness-role-separation-policy strict: " + role_errors[0]
                    )
        if not args.verify_only and key_custody_policy == "external":
            custody_errors = _external_key_custody_errors(
                witness_signer,
                manifest_signer or witness_signer,
                anchor_signer or witness_signer,
            )
            if custody_errors:
                raise CollectorError(
                    "--witness-key-custody-policy external requires "
                    + custody_errors[0]
                )
        pin_status: dict[str, bool] = {}
        if not args.verify_only:
            pin_errors, pin_status = _evaluate_signer_key_pins(
                witness_signer,
                manifest_signer,
                anchor_signer,
                anchor_role_active=bool(
                    witness_anchor_paths or anchor_signer is not None
                ),
                witness_pins=witness_signer_pins,
                manifest_pins=manifest_signer_pins,
                anchor_pins=anchor_signer_pins,
                policy=key_pin_policy,
            )
            if pin_errors:
                raise CollectorError(pin_errors[0])
        witness_anchors: list[dict[str, Any]] = []
        if args.verify_only:
            witness_anchors = [
                _load_witness_anchor_file(path) for path in witness_anchor_paths
            ]
        elif witness_anchor_paths and witness_signer is None:
            raise CollectorError(
                "--witness-anchor requires --witness-signing-key or --witness-signer-command"
            )
        elif witness_anchor_paths and not witness_anchor_bootstrap:
            for path in witness_anchor_paths:
                if not Path(path).exists():
                    raise CollectorError(
                        f"witness anchor missing ({path}): use --witness-anchor-bootstrap to initialize"
                    )
        if not args.verify_only:
            future_calls = 0
            if (
                witness_signer is not None
                and witness_signer.get("custody") == "external"
            ):
                future_calls += 1
            effective_manifest_signer = manifest_signer or witness_signer
            if (
                effective_manifest_signer is not None
                and effective_manifest_signer.get("custody") == "external"
            ):
                future_calls += 1
            if witness_anchor_paths:
                effective_anchor_signer = anchor_signer or witness_signer
                if (
                    effective_anchor_signer is not None
                    and effective_anchor_signer.get("custody") == "external"
                ):
                    future_calls += max(1, len(witness_anchor_paths))
            signer_audit.ensure_minimum_budget(future_calls)
    except CollectorError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if pin_bundle_meta is not None and pin_state_path is not None:
        try:
            pin_state_lock = _acquire_signer_pin_state_lock(
                pin_state_path, timeout=pin_state_lock_timeout
            )
            previous_pin_state = _load_signer_pin_state(pin_state_path)
            pin_state_status = _evaluate_pin_bundle_replay(
                pin_bundle_meta, previous_pin_state
            )
            pin_witness_binding = _load_latest_witness_pin_bundle_binding(out_dir)
            pin_witness_binding_status = _evaluate_witness_pin_bundle_binding(
                pin_bundle_meta, pin_witness_binding
            )
        except CheckpointError as exc:
            _release_signer_pin_state_lock(pin_state_lock)
            pin_state_lock = None
            print(str(exc), file=sys.stderr)
            return 2
    trust = {
        "public_keys": public_keys,
        "hmac_key": args.hmac_key.strip(),
        "revoked_key_ids": revoked_ids,
        "revocation_list": revocation_list,
        "revocation_public_key": revocation_public,
        "allow_unsigned": bool(args.allow_unsigned),
    }
    witness_trust = {
        "witness_public_keys": witness_public_keys,
        "witness_revoked_key_ids": witness_revoked_ids,
        "witness_manifest_public_keys": manifest_public_keys,
        "witness_anchor_public_keys": anchor_public_keys,
    }
    mirror_args = [str(path) for path in mirrors]
    if args.verify_only:
        try:
            report = verify_archive(
                out_dir,
                mirror_dirs=mirror_args,
                check_signatures=True,
                **trust,
                **witness_trust,
                witness_anchors=witness_anchors,
                witness_role_separation_policy=role_separation_policy,
            )
        except (CheckpointError, CollectorError) as exc:
            print(json.dumps({"status": "error", "error": str(exc)}, ensure_ascii=False, indent=2))
            return 1
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["valid"] else 1
    summary: dict[str, Any] | None = None
    try:
        try:
            raw = fetch_checkpoint(
                args.url,
                api_key=args.api_key,
                timeout=args.timeout,
                insecure=args.insecure,
            )
            doc, verification = verify_checkpoint_document(raw, **trust)
            summary = ingest_checkpoint(
                out_dir,
                doc,
                verification,
                mirror_dirs=mirror_args,
                witness_signer=witness_signer,
                witness_trust_public_keys=witness_public_keys,
                witness_revoked_key_ids=witness_revoked_ids,
                witness_manifest_signer=manifest_signer,
                witness_manifest_trust_public_keys=manifest_public_keys,
                witness_anchor_signer=anchor_signer,
                witness_anchor_trust_public_keys=anchor_public_keys,
                witness_anchor_paths=witness_anchor_paths,
                witness_history_max_records=witness_history_max_records,
                witness_anchor_bootstrap=witness_anchor_bootstrap,
                witness_role_separation_policy=role_separation_policy,
                witness_key_custody_policy=key_custody_policy,
                witness_key_pin_policy=key_pin_policy,
                witness_signer_pin_public_keys=witness_signer_pins,
                witness_manifest_signer_pin_public_keys=manifest_signer_pins,
                witness_anchor_signer_pin_public_keys=anchor_signer_pins,
                witness_pin_bundle=pin_bundle_meta,
                witness_signer_call_audit=signer_audit,
            )
        except (CheckpointError, CollectorError, OSError) as exc:
            print(
                json.dumps(
                    {"status": "error", "error": str(exc)},
                    ensure_ascii=False,
                    indent=2,
                )
            )
            return 1
        summary["witness_signer_audit"] = signer_audit.summary()
        summary["witness_signer_audit_binding_preflight"] = binding_preflight
        preflight_record_path = str(
            getattr(args, "witness_signer_audit_preflight_record", "") or ""
        ).strip()
        if preflight_record_path:
            try:
                preflight_record, preflight_record_sha256 = (
                    _persist_signer_audit_preflight_record(
                        preflight_record_path, binding_preflight
                    )
                )
            except CheckpointError as exc:
                print(
                    json.dumps(
                        {"status": "error", "error": str(exc)},
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return 1
            summary["witness_signer_audit_binding_preflight_record"] = {
                "record_version": preflight_record["record_version"],
                "record_type": preflight_record["record_type"],
                "path": str(Path(preflight_record_path)),
                "summary_sha256": preflight_record["summary_sha256"],
                "record_sha256": preflight_record_sha256,
                "written": True,
            }
        if (
            pin_bundle_meta is not None
            and pin_state_path is not None
            and pin_state_status is not None
        ):
            try:
                _persist_signer_pin_state(
                    pin_state_path, pin_bundle_meta, pin_state_status
                )
            except CheckpointError as exc:
                print(
                    json.dumps(
                        {"status": "error", "error": str(exc)},
                        ensure_ascii=False,
                        indent=2,
                    )
                )
                return 1
            summary["witness_pin_bundle_state"] = {
                "state_version": SIGNER_PIN_STATE_VERSION,
                "status": pin_state_status,
                "bundle_seq": pin_bundle_meta["bundle_seq"],
                "bundle_sha256": pin_bundle_meta["bundle_sha256"],
                "witness_binding_status": pin_witness_binding_status,
                "witness_bound_bundle_seq": (
                    pin_witness_binding["bundle_seq"]
                    if pin_witness_binding is not None
                    else None
                ),
                "path": str(pin_state_path),
                "lock_path": (
                    str(pin_state_lock["path"])
                    if pin_state_lock is not None
                    else str(_signer_pin_state_lock_path(pin_state_path))
                ),
                "lock_wait_ms": (
                    int(pin_state_lock["wait_ms"])
                    if pin_state_lock is not None
                    else 0
                ),
            }
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0
    finally:
        _release_signer_pin_state_lock(pin_state_lock)


if __name__ == "__main__":
    sys.exit(main())