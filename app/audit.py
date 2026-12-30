"""JSONL 合规审计留痕：只记录文本摘要与判定结果，不落原文。

每条记录额外写入 `seq`、`prev_hash`、`entry_hash` 形成防篡改哈希链；
可选配置 `AUDIT_HMAC_KEY` 后改用 HMAC-SHA256（推荐生产环境 API/MCP 共用同一密钥）。
追加与校验通过旁路 `.lock` 文件加跨进程文件锁，避免 API 与 MCP 两个容器并发写入时竞态。
可选配置 `AUDIT_MAX_BYTES` 后按大小轮转为 `audit.jsonl.00000001`… 归档段，新写入记录跨段延续同一哈希链。
`summary()` 与 `query()` 都会跨全部归档段和当前文件读取，便于按租户/端点/风险等级等条件检索审计明细。
可选配置 `AUDIT_ANCHOR_PATH` 后，每条记录写入/轮转完成后原子更新独立锚点文件（最新 `seq`/`head_hash`，配置 `AUDIT_HMAC_KEY` 时带签名）；`verify()` 会对比锚点，检出尾部截断、当前文件被删或整链重写。
可选配置 `AUDIT_ANCHOR_HISTORY_PATH` 后，每次锚点更新同时向独立 JSONL 追加锚点快照并形成历史哈希链；`verify()` 校验历史链完整性，并检出锚点/审计链一起被回滚到旧快照。
`export_bundle()` 在同一读锁下导出全部解析条目与带签名的 manifest（计数、链头、分段统计、锚点与锚点历史状态），供 `scripts/verify_audit_bundle.py` 离线验签。
可选配置 Ed25519 私钥（`AUDIT_SIGNING_PRIVATE_KEY_PATH` 或 `AUDIT_SIGNING_PRIVATE_KEY`）后，manifest 与锚点改用 Ed25519 非对称签名，
manifest 暴露公钥与 `key_id`，离线验签只需公钥即可验证，无需把签名私钥交给外部审计方。
`status()` 暴露进程内审计运行时计数与健康状态；配置 `AUDIT_FAIL_CLOSED=1` 后，审计写入或锚点更新失败时调用方应拒绝返回检测成功结果。
可选配置 Ed25519 签名的吊销列表（`AUDIT_SIGNING_REVOCATION_LIST_PATH` + `AUDIT_SIGNING_REVOCATION_PUBLIC_KEY` / `_PATH`）后，
运行期按文件 stat 变更热加载并校验签发方签名、`crl_version` 单调递增、同版本内容一致与 `next_update` 未过期；失败关闭且保留上次有效状态。
可选配置 `AUDIT_MIN_FREE_BYTES`（默认 64 MiB，0 关闭）后，启动期剩余空间低于阈值拒绝启动，
运行期每次追加前校验“剩余空间 >= 保留阈值 + 本条记录字节数”，不足时拒绝写入并计入失败关闭。
默认开启 `AUDIT_FSYNC=1`：每条审计记录写入后执行 flush + fsync，确认落盘后才更新锚点；
fsync 失败时回滚本次未同步的追加并计入写入失败（失败关闭），恢复后自动继续；生产环境必须为 1。
在 POSIX 平台上 `AUDIT_FSYNC=1` 还会对审计文件、轮转归档、锚点替换与锚点历史所在目录执行 fsync，
确保新建/重命名后的目录项在断电后仍可恢复（Windows 开发环境自动跳过目录 fsync）。
可选配置 `AUDIT_RETENTION_MAX_AGE_SECONDS`（非负整数秒，默认 0 关闭）后，按归档段 mtime 裁剪超过年龄上限的旧段，
始终保留最新 1 个归档段；启动期执行保留策略即时收敛并记录 `startup_retention_*` 状态。
可选配置 `AUDIT_RETENTION_AUTO_INTERVAL_SECONDS`（非负整数秒，默认 0 关闭）后，后台线程按周期自动执行
运行时保留对账（与手动对账共用跨进程文件锁），记录 `auto_retention_*` 状态并在失败时降级健康检查。
可选配置 `AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS`（默认 300 秒）后，自动调度线程记录最近周期开始时间、
最近耗时与下一周期截止时间；线程停止或下一周期超过截止时间加宽限期仍未完成时标记调度退化并降级健康检查。
可选配置 `AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS`（默认 30 秒，0 禁用）限制自动对账等待进程内锁
（`_crypto_lock`、实例锁）与跨进程文件锁的统一超时预算，超时记为本轮失败并累计
`auto_retention_lock_timeouts`，后台线程在下一周期继续重试；状态记录总等待与分阶段等待耗时。
可选配置 `AUDIT_RETENTION_AUTO_JITTER_SECONDS`（非负整数秒，默认 0 关闭）后，每次自动调度等待
在基础间隔上叠加 `[0, J]` 随机抖动，降低多进程同时唤醒争用；可选配置
`AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS`（非负整数秒，默认 0 关闭）后，连续失败后的下一次等待
按 `interval * 2^(连续失败次数)` 指数退避并以上限截断，成功对账后恢复基础间隔。
可选配置 `AUDIT_RETENTION_AUTO_HISTORY_SIZE`（非负整数，默认 20，最大 200，0 关闭）后，
在进程内保留最近 N 次自动对账运行结果（按完成时间由新到旧），并记录失败恢复次数、
最近失败时间与错误；失败恢复后错误字段清空，但最近失败信息与历史仍保留。
运行时可通过 `pause_auto_retention_scheduler()` / `resume_auto_retention_scheduler()` 暂停与恢复调度：
暂停时清空下一周期截止时间并保留后台线程，看门狗不误报 overdue/降级；恢复时按当前退避与抖动重新计算下一周期。
可选配置 `AUDIT_RETENTION_AUTO_CONTROL_PATH` 后，暂停/恢复状态持久化为共享 JSON 状态文件（带序号、跨进程 `.lock`
与原子替换+fsync），API/MCP 多进程共享同一暂停状态并自动同步；进程重启后恢复已持久化的暂停状态，同步失败记录错误并失败关闭控制端点。
"""

from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import hmac
import json
import logging
import os
import random
import re
import shutil
import threading
import time
import uuid
from collections import Counter, deque
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

if os.name == "nt":  # pragma: no cover - 平台分支
    import msvcrt
else:  # pragma: no cover - 平台分支
    import fcntl

logger = logging.getLogger("ecommerce_compliance.audit")


class AuditExportStreamError(Exception):
    """流式审计导出临时文件写入失败。"""


class AuditStartupVerificationError(RuntimeError):
    """启动期审计链预检失败：拒绝在损坏/被篡改的审计历史上继续服务。"""


class AuditStorageSpaceError(RuntimeError):
    """启动期审计存储剩余空间低于保留阈值：拒绝启动以避免写满磁盘。"""


class AuditRetentionError(RuntimeError):
    """启动期审计保留策略对账/裁剪失败：拒绝在未收敛的保留状态上继续服务。"""


class AuditLockTimeoutError(AuditRetentionError):
    """自动对账等待跨进程审计文件锁超时：本轮失败并等待下一周期重试。"""


_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
GENESIS_HASH = "0" * 64
MAX_VERIFY_ERRORS = 20
DEFAULT_AUDIT_MIN_FREE_BYTES = 64 * 1024 * 1024
DEFAULT_AUTO_RETENTION_OVERDUE_GRACE_SECONDS = 300
DEFAULT_AUTO_RETENTION_LOCK_TIMEOUT_SECONDS = 30
DEFAULT_AUTO_RETENTION_HISTORY_SIZE = 20
MAX_AUTO_RETENTION_HISTORY_SIZE = 200
AUTO_RETENTION_CONTROL_POLL_SECONDS = 0.25
_CONTROL_SIGNATURE_FIELDS = ("signature_algorithm", "key_id", "public_key", "signature")
_LOCK_BUSY_ERRNOS = {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}


def _parse_nonnegative_int(raw: str | None) -> int:
    try:
        return max(0, int(str(raw).strip()))
    except (TypeError, ValueError):
        return 0


def _parse_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")

_PATH_LOCKS: dict[str, threading.Lock] = {}
_PATH_LOCKS_GUARD = threading.Lock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _utc_from_epoch(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def sanitize_request_id(value: str | None) -> str:
    supplied = (value or "").strip()
    if _REQUEST_ID_RE.fullmatch(supplied):
        return supplied
    return uuid.uuid4().hex[:16]


def hash_texts(texts: list[str]) -> str:
    serialized = json.dumps(texts, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _directory_fsync_supported() -> bool:
    """POSIX 支持对目录 fd 执行 fsync；Windows 无法打开目录句柄，开发环境跳过。"""
    return os.name != "nt"


def _fsync_directory(path: Path) -> None:
    """确保持久化目录项变更（文件新建、轮转重命名、锚点原子替换）；Windows 为 no-op。"""
    if not _directory_fsync_supported():
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    fd = os.open(str(path), flags)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _path_lock(path: Path) -> threading.Lock:
    key = str(path.resolve())
    with _PATH_LOCKS_GUARD:
        lock = _PATH_LOCKS.get(key)
        if lock is None:
            lock = threading.Lock()
            _PATH_LOCKS[key] = lock
        return lock


@contextmanager
def _interprocess_lock(
    lock_path: Path,
    *,
    timeout_seconds: float | None = None,
    timeout_error_label: float | None = None,
) -> Iterator[None]:
    """对旁路锁文件加排他锁；同一进程内由 _path_lock 串行，跨进程由 OS 文件锁串行。

    ``timeout_seconds`` 为 ``None`` 时保持阻塞等待；为数字时非阻塞轮询并在超时后抛出
    :class:`AuditLockTimeoutError`（``0`` 表示仅立即尝试一次）。``timeout_error_label``
    可指定超时错误文案中展示的总超时预算（默认使用本阶段 ``timeout_seconds``）。
    """
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    handle = lock_path.open("a+b")
    try:
        if os.name == "nt":
            # 不能 read 锁文件：其他进程持有 msvcrt 排他锁时读取会直接 EACCES。
            handle.seek(0, os.SEEK_END)
            if handle.tell() == 0:
                handle.write(b"\0")
                handle.flush()

            def _try_lock() -> bool:
                handle.seek(0)
                try:
                    # 始终非阻塞尝试，由外层按阻塞/超时语义统一轮询。
                    # msvcrt 的 LK_LOCK 只重试约 10 秒后会抛 EDEADLK，不能保证无限阻塞等待。
                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                    return True
                except OSError as exc:
                    if exc.errno in _LOCK_BUSY_ERRNOS:
                        return False
                    raise

            def _unlock() -> None:
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            def _try_lock() -> bool:
                try:
                    mode = fcntl.LOCK_EX if timeout_seconds is None else fcntl.LOCK_EX | fcntl.LOCK_NB
                    fcntl.flock(handle.fileno(), mode)
                    return True
                except OSError as exc:
                    if timeout_seconds is not None and exc.errno in _LOCK_BUSY_ERRNOS:
                        return False
                    raise

            def _unlock() -> None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

        if timeout_seconds is None:
            while not _try_lock():
                time.sleep(0.05)
        else:
            timeout = max(0.0, float(timeout_seconds))
            display_timeout = (
                timeout
                if timeout_error_label is None
                else max(0.0, float(timeout_error_label))
            )
            deadline = time.monotonic() + timeout
            while not _try_lock():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise AuditLockTimeoutError(
                        f"audit retention lock wait timed out after {display_timeout:g}s"
                    )
                time.sleep(min(0.05, remaining))
        try:
            yield
        finally:
            _unlock()
    finally:
        handle.close()


def _acquire_lock_before_deadline(
    lock: Any,
    *,
    deadline: float | None,
    timeout_value: float,
    wait_record: dict[str, float | None],
    stage: str,
) -> None:
    """在统一截止时间前获取进程内锁；超时记录阶段等待时间并抛出 ``AuditLockTimeoutError``。"""
    started = time.monotonic()
    if deadline is None:
        acquired = bool(lock.acquire())
    else:
        remaining = deadline - started
        if remaining > 0:
            acquired = bool(lock.acquire(timeout=remaining))
        else:
            acquired = bool(lock.acquire(blocking=False))
    wait_record[stage] = round(max(0.0, time.monotonic() - started), 6)
    if not acquired:
        raise AuditLockTimeoutError(
            f"audit retention lock wait timed out after {timeout_value:g}s"
        )


@contextmanager
def _lock_before_deadline(
    lock: Any,
    *,
    deadline: float | None,
    timeout_value: float,
    wait_record: dict[str, float | None],
    stage: str,
) -> Iterator[None]:
    _acquire_lock_before_deadline(
        lock,
        deadline=deadline,
        timeout_value=timeout_value,
        wait_record=wait_record,
        stage=stage,
    )
    try:
        yield
    finally:
        lock.release()


def _is_seq(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 1


def _is_nonnegative_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_hex64(value: Any) -> bool:
    return isinstance(value, str) and bool(_HEX64_RE.fullmatch(value))


def _compute_entry_hash(entry: dict[str, Any], hmac_key: str = "") -> str:
    payload = {key: value for key, value in entry.items() if key != "entry_hash"}
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    data = canonical.encode("utf-8")
    if hmac_key:
        return hmac.new(hmac_key.encode("utf-8"), data, hashlib.sha256).hexdigest()
    return hashlib.sha256(data).hexdigest()


def _compute_control_state_sha256(state: dict[str, Any]) -> str:
    canonical = json.dumps(state, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_control_anchor_entry_hash(entry: dict[str, Any]) -> str:
    payload = {
        key: value
        for key, value in entry.items()
        if key != "entry_hash" and key not in _CONTROL_SIGNATURE_FIELDS
    }
    canonical = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _compute_anchor_signature(record: dict[str, Any], hmac_key: str) -> str:
    unsigned = {key: value for key, value in record.items() if key != "signature"}
    canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hmac.new(hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


def _compute_manifest_signature(manifest: dict[str, Any], hmac_key: str) -> str:
    unsigned = {key: value for key, value in manifest.items() if key != "signature"}
    canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hmac.new(hmac_key.encode("utf-8"), canonical.encode("utf-8"), hashlib.sha256).hexdigest()


_KEY_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")


def _load_ed25519_private_key(raw: str) -> Ed25519PrivateKey:
    """从 PEM 文本加载 Ed25519 私钥；兼容 env 中的字面 `\\n` 与 base64(PEM)。"""
    text = raw.strip()
    if not text:
        raise ValueError("empty signing key")
    if "\\n" in text:
        text = text.replace("\\n", "\n")
    if "BEGIN" not in text:
        try:
            decoded = base64.b64decode(text, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            decoded = ""
        if "BEGIN" in decoded:
            text = decoded
    key = serialization.load_pem_private_key(text.encode("utf-8"), password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("audit signing key must be an Ed25519 private key")
    return key


def _ed25519_public_raw(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def _load_ed25519_public_key(raw: str) -> Ed25519PublicKey:
    """加载可信 Ed25519 公钥：PEM（SubjectPublicKeyInfo）、字面 `\\n` 或 base64 原始 32 字节。"""
    text = raw.strip()
    if not text:
        raise ValueError("empty trusted public key")
    if "\\n" in text:
        text = text.replace("\\n", "\n")
    if "BEGIN" in text:
        key = serialization.load_pem_public_key(text.encode("utf-8"))
        if not isinstance(key, Ed25519PublicKey):
            raise ValueError("trusted public key must be an Ed25519 public key")
        return key
    try:
        key_bytes = base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("trusted public key must be PEM or base64 raw 32 bytes") from exc
    if len(key_bytes) != 32:
        raise ValueError("trusted Ed25519 raw public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(key_bytes)


def _ed25519_public_b64(public_key: Ed25519PublicKey) -> tuple[bytes, str]:
    raw = public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw, base64.b64encode(raw).decode("ascii")


def _parse_trusted_public_key_entries(raw: str) -> list[Any]:
    """解析可信公钥配置：JSON 数组（字符串或 {key_id, public_key}）、单个对象/字符串，或裸 PEM。"""
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return [text]
    if isinstance(parsed, (str, dict)):
        return [parsed]
    if isinstance(parsed, list):
        return parsed
    raise ValueError("trusted public keys must be a JSON array, object, string, or PEM")


def _parse_revoked_key_ids(raw: str) -> list[str]:
    """解析吊销 key_id 列表：JSON 字符串数组、单个字符串或逗号分隔字符串。"""
    text = raw.strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        values: list[Any] = text.split(",")
    else:
        if isinstance(parsed, str):
            values = parsed.split(",")
        elif isinstance(parsed, list):
            values = parsed
        else:
            raise ValueError("revoked key ids must be a JSON array, string, or comma-separated list")
    result: list[str] = []
    for index, item in enumerate(values, start=1):
        if not isinstance(item, str):
            raise ValueError(f"revoked key id #{index} must be a string")
        key_id = item.strip()
        if not key_id:
            continue
        if not _KEY_ID_RE.fullmatch(key_id):
            raise ValueError(
                f"revoked key id must match [A-Za-z0-9._:-]{{1,128}}: {key_id!r}"
            )
        if key_id not in result:
            result.append(key_id)
    return result


def _compute_ed25519_signature(payload: dict[str, Any], private_key: Ed25519PrivateKey) -> str:
    unsigned = {key: value for key, value in payload.items() if key != "signature"}
    canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    signature = private_key.sign(canonical.encode("utf-8"))
    return base64.b64encode(signature).decode("ascii")


def _verify_ed25519_signature(
    payload: dict[str, Any], signature_b64: Any, public_key: Any
) -> bool:
    if not isinstance(signature_b64, str) or not signature_b64:
        return False
    unsigned = {key: value for key, value in payload.items() if key != "signature"}
    canonical = json.dumps(unsigned, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    try:
        signature = base64.b64decode(signature_b64, validate=True)
        if len(signature) != 64:
            return False
        public_key.verify(signature, canonical.encode("utf-8"))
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


def _parse_signed_revocation_list(text: str, public_key: Ed25519PublicKey) -> dict[str, Any]:
    """校验带 Ed25519 签名的吊销列表并返回规范化的字段。"""
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError("revocation list is not valid JSON") from exc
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
    raw_public = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    derived_authority_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    authority_key_id = doc.get("authority_key_id")
    if authority_key_id is not None:
        if not isinstance(authority_key_id, str) or authority_key_id != derived_authority_id:
            raise ValueError("authority_key_id does not match revocation public key")
    if not _verify_ed25519_signature(doc, doc.get("signature"), public_key):
        raise ValueError("revocation list signature invalid")
    return {
        "version": crl_version,
        "issued_at": str(issued_at),
        "next_update": str(next_update),
        "issued_dt": issued_dt,
        "next_update_dt": next_update_dt,
        "revoked_key_ids": sorted(revoked),
    }


def _read_last_nonempty_line(path: Path) -> str | None:
    """只读取文件末尾一段，避免每次追加审计都全量读盘。"""
    try:
        size = path.stat().st_size
        if size <= 0:
            return None
        with path.open("rb") as handle:
            position = size
            buffer = b""
            chunk_size = 4096
            while position > 0:
                step = min(chunk_size, position)
                position -= step
                handle.seek(position)
                buffer = handle.read(step) + buffer
                stripped = buffer.rstrip(b"\r\n")
                if b"\n" in stripped:
                    raw = stripped.rsplit(b"\n", 1)[-1].strip()
                    return raw.decode("utf-8", errors="replace") if raw else None
                if position == 0:
                    raw = stripped.strip()
                    return raw.decode("utf-8", errors="replace") if raw else None
    except OSError:
        return None
    return None


class AuditLog:
    def __init__(
        self,
        path: str = "",
        hmac_key: str | None = None,
        max_bytes: int | None = None,
        anchor_path: str | None = None,
        anchor_history_path: str | None = None,
        fail_closed: bool | None = None,
        verify_on_start: bool | None = None,
        signing_private_key_path: str | None = None,
        signing_private_key_pem: str | None = None,
        signing_key_id: str | None = None,
        signing_trusted_public_keys: str | None = None,
        signing_trusted_public_keys_path: str | None = None,
        signing_revoked_key_ids: str | None = None,
        signing_revocation_list_path: str | None = None,
        signing_revocation_public_key: str | None = None,
        signing_revocation_public_key_path: str | None = None,
        min_free_bytes: int | None = None,
        fsync: bool | None = None,
        retention_segments: int | None = None,
        retention_max_bytes: int | None = None,
        retention_max_age_seconds: int | None = None,
        retention_auto_interval_seconds: int | None = None,
        retention_auto_overdue_grace_seconds: int | None = None,
        retention_auto_lock_timeout_seconds: int | None = None,
        retention_auto_jitter_seconds: int | None = None,
        retention_auto_backoff_max_seconds: int | None = None,
        retention_auto_history_size: int | None = None,
        retention_auto_control_path: str | None = None,
        retention_auto_control_anchor_path: str | None = None,
        retention_auto_control_witness_path: str | None = None,
        retention_auto_control_witness_pin_path: str | None = None,
    ) -> None:
        self.path: Path | None = Path(path).expanduser() if path else None
        self.hmac_key = (hmac_key if hmac_key is not None else os.getenv("AUDIT_HMAC_KEY", "")).strip()
        if max_bytes is None:
            max_bytes = _parse_nonnegative_int(os.getenv("AUDIT_MAX_BYTES"))
        self.max_bytes = max(0, int(max_bytes))
        if retention_segments is None:
            retention_segments = _parse_nonnegative_int(os.getenv("AUDIT_RETENTION_SEGMENTS"))
        self.retention_segments = max(0, int(retention_segments))
        if retention_max_bytes is None:
            retention_max_bytes = _parse_nonnegative_int(os.getenv("AUDIT_RETENTION_MAX_BYTES"))
        self.retention_max_bytes = max(0, int(retention_max_bytes))
        if retention_max_age_seconds is None:
            retention_max_age_seconds = _parse_nonnegative_int(
                os.getenv("AUDIT_RETENTION_MAX_AGE_SECONDS")
            )
        self.retention_max_age_seconds = max(0, int(retention_max_age_seconds))
        if retention_auto_interval_seconds is None:
            retention_auto_interval_seconds = _parse_nonnegative_int(
                os.getenv("AUDIT_RETENTION_AUTO_INTERVAL_SECONDS")
            )
        self.auto_retention_interval_seconds = max(0, int(retention_auto_interval_seconds))
        if retention_auto_overdue_grace_seconds is None:
            raw_grace = os.getenv("AUDIT_RETENTION_AUTO_OVERDUE_GRACE_SECONDS")
            if raw_grace is None or not raw_grace.strip():
                retention_auto_overdue_grace_seconds = (
                    DEFAULT_AUTO_RETENTION_OVERDUE_GRACE_SECONDS
                )
            else:
                retention_auto_overdue_grace_seconds = _parse_nonnegative_int(raw_grace)
        self.auto_retention_overdue_grace_seconds = max(
            0, int(retention_auto_overdue_grace_seconds)
        )
        if retention_auto_lock_timeout_seconds is None:
            raw_lock_timeout = os.getenv("AUDIT_RETENTION_AUTO_LOCK_TIMEOUT_SECONDS")
            if raw_lock_timeout is None or not raw_lock_timeout.strip():
                retention_auto_lock_timeout_seconds = (
                    DEFAULT_AUTO_RETENTION_LOCK_TIMEOUT_SECONDS
                )
            else:
                retention_auto_lock_timeout_seconds = _parse_nonnegative_int(raw_lock_timeout)
        self.auto_retention_lock_timeout_seconds = max(
            0, int(retention_auto_lock_timeout_seconds)
        )
        if retention_auto_jitter_seconds is None:
            retention_auto_jitter_seconds = _parse_nonnegative_int(
                os.getenv("AUDIT_RETENTION_AUTO_JITTER_SECONDS")
            )
        self.auto_retention_jitter_seconds = max(
            0, int(retention_auto_jitter_seconds)
        )
        if retention_auto_backoff_max_seconds is None:
            retention_auto_backoff_max_seconds = _parse_nonnegative_int(
                os.getenv("AUDIT_RETENTION_AUTO_BACKOFF_MAX_SECONDS")
            )
        self.auto_retention_backoff_max_seconds = max(
            0, int(retention_auto_backoff_max_seconds)
        )
        if retention_auto_history_size is None:
            raw_history_size = os.getenv("AUDIT_RETENTION_AUTO_HISTORY_SIZE")
            if raw_history_size is None or not raw_history_size.strip():
                retention_auto_history_size = DEFAULT_AUTO_RETENTION_HISTORY_SIZE
            else:
                retention_auto_history_size = _parse_nonnegative_int(raw_history_size)
        self.auto_retention_history_size = min(
            MAX_AUTO_RETENTION_HISTORY_SIZE,
            max(0, int(retention_auto_history_size)),
        )
        if retention_auto_control_path is None:
            retention_auto_control_path = os.getenv(
                "AUDIT_RETENTION_AUTO_CONTROL_PATH", ""
            )
        raw_control_path = str(retention_auto_control_path or "").strip()
        self.auto_retention_control_path: Path | None = (
            Path(raw_control_path).expanduser() if raw_control_path else None
        )
        self.auto_retention_control_lock_path: Path | None = (
            self.auto_retention_control_path.with_name(
                self.auto_retention_control_path.name + ".lock"
            )
            if self.auto_retention_control_path is not None
            else None
        )
        if retention_auto_control_anchor_path is None:
            retention_auto_control_anchor_path = os.getenv(
                "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH", ""
            )
        raw_control_anchor_path = str(
            retention_auto_control_anchor_path or ""
        ).strip()
        self.auto_retention_control_anchor_path: Path | None = (
            Path(raw_control_anchor_path).expanduser()
            if raw_control_anchor_path
            else None
        )
        self.auto_retention_control_anchor_error: str | None = None
        if retention_auto_control_witness_path is None:
            retention_auto_control_witness_path = os.getenv(
                "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH", ""
            )
        raw_control_witness_path = str(
            retention_auto_control_witness_path or ""
        ).strip()
        self.auto_retention_control_witness_path: Path | None = (
            Path(raw_control_witness_path).expanduser()
            if raw_control_witness_path
            else None
        )
        self.auto_retention_control_witness_error: str | None = None
        if retention_auto_control_witness_pin_path is None:
            retention_auto_control_witness_pin_path = os.getenv(
                "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH", ""
            )
        raw_control_witness_pin_path = str(
            retention_auto_control_witness_pin_path or ""
        ).strip()
        self.auto_retention_control_witness_pin_path: Path | None = (
            Path(raw_control_witness_pin_path).expanduser()
            if raw_control_witness_pin_path
            else None
        )
        self.auto_retention_control_witness_pin_error: str | None = None
        self.retention_pruned_segments = 0
        self.retention_pruned_bytes = 0
        self.retention_error: str | None = None
        if min_free_bytes is None:
            raw_min_free = os.getenv("AUDIT_MIN_FREE_BYTES")
            if raw_min_free is None or not raw_min_free.strip():
                min_free_bytes = DEFAULT_AUDIT_MIN_FREE_BYTES
            else:
                min_free_bytes = _parse_nonnegative_int(raw_min_free)
        self.min_free_bytes = max(0, int(min_free_bytes))
        self.fsync = (
            bool(fsync)
            if fsync is not None
            else _parse_bool(os.getenv("AUDIT_FSYNC"), True)
        )
        self.startup_disk_checked = False
        self.startup_disk_free_bytes: int | None = None
        self.startup_disk_low: bool | None = None
        self.startup_retention_checked = False
        self.startup_retention_checked_at: str | None = None
        self.startup_retention_pruned_segments = 0
        self.startup_retention_pruned_bytes = 0
        self.startup_retention_manifest_updated = False
        self.startup_retention_error: str | None = None
        self.manual_retention_checked = False
        self.manual_retention_checked_at: str | None = None
        self.manual_retention_pruned_segments = 0
        self.manual_retention_pruned_bytes = 0
        self.manual_retention_manifest_updated = False
        self.manual_retention_error: str | None = None
        self.auto_retention_runs = 0
        self.auto_retention_failures = 0
        self.auto_retention_consecutive_failures = 0
        self.auto_retention_checked = False
        self.auto_retention_checked_at: str | None = None
        self.auto_retention_succeeded_at: str | None = None
        self.auto_retention_changed = False
        self.auto_retention_pruned_segments = 0
        self.auto_retention_pruned_bytes = 0
        self.auto_retention_manifest_updated = False
        self.auto_retention_manifest_updates = 0
        self.auto_retention_error: str | None = None
        self.auto_retention_scheduler_started_at: str | None = None
        self.auto_retention_last_started_at: str | None = None
        self.auto_retention_last_duration_seconds: float | None = None
        self.auto_retention_lock_timeouts = 0
        self.auto_retention_last_lock_wait_seconds: float | None = None
        self.auto_retention_last_crypto_lock_wait_seconds: float | None = None
        self.auto_retention_last_instance_lock_wait_seconds: float | None = None
        self.auto_retention_last_file_lock_wait_seconds: float | None = None
        self.auto_retention_last_jitter_seconds: float | None = None
        self.auto_retention_recoveries = 0
        self.auto_retention_last_failure_at: str | None = None
        self.auto_retention_last_failure_error: str | None = None
        self.auto_retention_paused = False
        self.auto_retention_paused_at: str | None = None
        self.auto_retention_last_resumed_at: str | None = None
        self.auto_retention_pauses = 0
        self.auto_retention_resumes = 0
        self._auto_retention_history: deque[dict[str, Any]] = deque(
            maxlen=self.auto_retention_history_size
        )
        self._auto_retention_next_run_at: str | None = None
        self._auto_retention_next_run_monotonic: float | None = None
        self._auto_retention_next_delay_seconds: float | None = None
        self._auto_retention_backoff_active = False
        self._auto_retention_started = False
        self._auto_retention_stop: threading.Event | None = None
        self._auto_retention_thread: threading.Thread | None = None
        self._auto_retention_lock = threading.Lock()
        self._auto_retention_cond = threading.Condition()
        self._auto_retention_control_seq = 0
        self.auto_retention_control_sync_errors = 0
        self.auto_retention_control_last_sync_error: str | None = None
        self._auto_retention_control_applied_seq = 0
        self._auto_retention_control_signed = False
        self._auto_retention_control_signature_key_id: str | None = None
        self._auto_retention_control_last_sig: Any = None
        self._auto_retention_control_seen = False
        self._auto_retention_control_missing_reported = False
        self._auto_retention_control_anchor_sequence = 0
        self._auto_retention_control_anchor_hash: str | None = None
        self._auto_retention_control_anchor_entries = 0
        self._auto_retention_control_witness_sequence = 0
        self._auto_retention_control_witness_hash: str | None = None
        self._auto_retention_control_witness_entries = 0
        self._auto_retention_control_witness_pin_sequence = 0
        self._auto_retention_control_witness_pin_hash: str | None = None
        self._auto_retention_control_witness_pin_entries = 0
        raw_anchor = anchor_path if anchor_path is not None else os.getenv("AUDIT_ANCHOR_PATH", "")
        self.anchor_path: Path | None = Path(raw_anchor.strip()).expanduser() if raw_anchor.strip() else None
        raw_anchor_history = (
            anchor_history_path
            if anchor_history_path is not None
            else os.getenv("AUDIT_ANCHOR_HISTORY_PATH", "")
        )
        self.anchor_history_path: Path | None = (
            Path(raw_anchor_history.strip()).expanduser() if raw_anchor_history.strip() else None
        )
        self.retention_manifest_path: Path | None = (
            self.path.with_name(self.path.name + ".retention.json")
            if self.path is not None
            else None
        )
        if self.auto_retention_control_path is not None:
            control_resolved = self.auto_retention_control_path.resolve()
            for label, other in (
                ("audit log path", self.path),
                ("retention manifest path", self.retention_manifest_path),
                ("audit anchor path", self.anchor_path),
                ("audit anchor history path", self.anchor_history_path),
                ("control state anchor path", self.auto_retention_control_anchor_path),
                ("control state witness path", self.auto_retention_control_witness_path),
                ("control state witness pin path", self.auto_retention_control_witness_pin_path),
            ):
                if other is not None and other.resolve() == control_resolved:
                    raise ValueError(
                        f"AUDIT_RETENTION_AUTO_CONTROL_PATH conflicts with {label}"
                    )
        if self.auto_retention_control_anchor_path is not None:
            if self.auto_retention_control_path is None:
                self.auto_retention_control_anchor_error = (
                    "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH requires "
                    "AUDIT_RETENTION_AUTO_CONTROL_PATH"
                )
                self.auto_retention_control_anchor_path = None
            else:
                try:
                    anchor_resolved = self.auto_retention_control_anchor_path.resolve()
                    conflicts: list[str] = []
                    for label, other in (
                        ("control state path", self.auto_retention_control_path),
                        ("control lock path", self.auto_retention_control_lock_path),
                        ("audit log path", self.path),
                        ("retention manifest path", self.retention_manifest_path),
                        ("audit anchor path", self.anchor_path),
                        ("audit anchor history path", self.anchor_history_path),
                        ("control state witness path", self.auto_retention_control_witness_path),
                        ("control state witness pin path", self.auto_retention_control_witness_pin_path),
                    ):
                        if other is not None and other.resolve() == anchor_resolved:
                            conflicts.append(label)
                    if conflicts:
                        self.auto_retention_control_anchor_error = (
                            "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH conflicts with "
                            + ", ".join(conflicts)
                        )
                except OSError:
                    pass
        if self.auto_retention_control_witness_path is not None:
            if (
                self.auto_retention_control_path is None
                or self.auto_retention_control_anchor_path is None
            ):
                self.auto_retention_control_witness_error = (
                    "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH requires "
                    "AUDIT_RETENTION_AUTO_CONTROL_PATH and "
                    "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH"
                )
                self.auto_retention_control_witness_path = None
            else:
                try:
                    witness_resolved = self.auto_retention_control_witness_path.resolve()
                    conflicts = []
                    for label, other in (
                        ("control state path", self.auto_retention_control_path),
                        ("control lock path", self.auto_retention_control_lock_path),
                        ("control state anchor path", self.auto_retention_control_anchor_path),
                        ("audit log path", self.path),
                        ("retention manifest path", self.retention_manifest_path),
                        ("audit anchor path", self.anchor_path),
                        ("audit anchor history path", self.anchor_history_path),
                        ("control state witness pin path", self.auto_retention_control_witness_pin_path),
                    ):
                        if other is not None and other.resolve() == witness_resolved:
                            conflicts.append(label)
                    if conflicts:
                        self.auto_retention_control_witness_error = (
                            "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH conflicts with "
                            + ", ".join(conflicts)
                        )
                        self.auto_retention_control_witness_path = None
                except OSError:
                    pass
        if self.auto_retention_control_witness_pin_path is not None:
            if (
                self.auto_retention_control_path is None
                or self.auto_retention_control_anchor_path is None
                or self.auto_retention_control_witness_path is None
            ):
                self.auto_retention_control_witness_pin_error = (
                    "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH requires "
                    "AUDIT_RETENTION_AUTO_CONTROL_PATH, "
                    "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH and "
                    "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH"
                )
                self.auto_retention_control_witness_pin_path = None
            else:
                try:
                    pin_resolved = self.auto_retention_control_witness_pin_path.resolve()
                    conflicts = []
                    for label, other in (
                        ("control state path", self.auto_retention_control_path),
                        ("control lock path", self.auto_retention_control_lock_path),
                        ("control state anchor path", self.auto_retention_control_anchor_path),
                        ("control state witness path", self.auto_retention_control_witness_path),
                        ("audit log path", self.path),
                        ("retention manifest path", self.retention_manifest_path),
                        ("audit anchor path", self.anchor_path),
                        ("audit anchor history path", self.anchor_history_path),
                    ):
                        if other is not None and other.resolve() == pin_resolved:
                            conflicts.append(label)
                    if conflicts:
                        self.auto_retention_control_witness_pin_error = (
                            "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PIN_PATH conflicts with "
                            + ", ".join(conflicts)
                        )
                        self.auto_retention_control_witness_pin_path = None
                except OSError:
                    pass
        self.anchor_history_error: str | None = None
        self.fail_closed = (
            bool(fail_closed)
            if fail_closed is not None
            else _parse_bool(os.getenv("AUDIT_FAIL_CLOSED"), False)
        )
        self.verify_on_start = (
            bool(verify_on_start)
            if verify_on_start is not None
            else _parse_bool(os.getenv("AUDIT_VERIFY_ON_START"), True)
        )
        self.startup_verify_enabled = self.verify_on_start
        self.startup_verify_performed = False
        self.startup_verify_valid: bool | None = None
        self.startup_verify_checked_at: str | None = None
        self.startup_verify_checked_lines = 0
        self.startup_verify_segments = 0
        self.startup_verify_first_seq: int | None = None
        self.startup_verify_last_seq: int | None = None
        self.startup_verify_error: str | None = None
        self.enabled = False
        self.last_error: str | None = None
        self.last_error_at: str | None = None
        self.records_written = 0
        self.write_failures = 0
        self.anchor_writes = 0
        self.anchor_failures = 0
        self.consecutive_failures = 0
        self._misconfigured = False
        self._stats_lock = threading.Lock()
        if self.auto_retention_control_anchor_error:
            self._misconfigured = True
            self._set_last_error(self.auto_retention_control_anchor_error)
            logger.warning(
                "audit control state anchor misconfigured: %s",
                self.auto_retention_control_anchor_error,
            )
        if self.auto_retention_control_witness_error:
            self._misconfigured = True
            self._set_last_error(self.auto_retention_control_witness_error)
            logger.warning(
                "audit control state witness misconfigured: %s",
                self.auto_retention_control_witness_error,
            )
        if self.auto_retention_control_witness_pin_error:
            self._misconfigured = True
            self._set_last_error(self.auto_retention_control_witness_pin_error)
            logger.warning(
                "audit control state witness pin misconfigured: %s",
                self.auto_retention_control_witness_pin_error,
            )
        self._lock = _path_lock(self.path) if self.path is not None else threading.Lock()
        self._crypto_lock = threading.RLock()
        self.signing_key: Ed25519PrivateKey | None = None
        self.public_key_raw: bytes | None = None
        self.public_key_b64: str | None = None
        self.signing_key_id: str | None = None
        self.signing_error: str | None = None
        self._loaded_signing_key: Ed25519PrivateKey | None = None
        self._loaded_key_id: str | None = None
        self._loaded_public_raw: bytes | None = None
        self._loaded_public_b64: str | None = None
        self.trusted_public_keys: dict[str, tuple[bytes, str]] = {}
        self.trusted_key_ids: list[str] = []
        self.trust_store_error: str | None = None
        self.revoked_key_ids: list[str] = []
        self.revoked_store_error: str | None = None
        self._static_revoked_key_ids: list[str] = []
        self._crl_revoked_key_ids: list[str] = []
        self.revocation_list_path: Path | None = None
        self.revocation_authority_public_key: Ed25519PublicKey | None = None
        self.revocation_list_authority_key_id: str | None = None
        self.revocation_list_error: str | None = None
        self.revocation_list_version: int | None = None
        self.revocation_list_issued_at: str | None = None
        self.revocation_list_next_update: str | None = None
        self._revocation_next_update_dt: datetime | None = None
        self.revocation_list_sha256: str | None = None
        self.revocation_list_load_count = 0
        self._revocation_stat_sig: Any = None
        self._revocation_error_state: Any = None
        raw_signing_path = (
            signing_private_key_path
            if signing_private_key_path is not None
            else os.getenv("AUDIT_SIGNING_PRIVATE_KEY_PATH", "")
        )
        raw_signing_pem = (
            signing_private_key_pem
            if signing_private_key_pem is not None
            else os.getenv("AUDIT_SIGNING_PRIVATE_KEY", "")
        )
        raw_key_id = (
            signing_key_id
            if signing_key_id is not None
            else os.getenv("AUDIT_SIGNING_KEY_ID", "")
        )
        self.signing_requested = bool(raw_signing_path.strip() or raw_signing_pem.strip())
        if self.signing_requested:
            try:
                if raw_signing_path.strip():
                    key_path = Path(raw_signing_path.strip()).expanduser()
                    pem_text = key_path.read_text(encoding="utf-8")
                else:
                    pem_text = raw_signing_pem
                loaded_key = _load_ed25519_private_key(pem_text)
                raw_public = _ed25519_public_raw(loaded_key)
                key_id = raw_key_id.strip() or (
                    f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
                )
                if not _KEY_ID_RE.fullmatch(key_id):
                    raise ValueError(
                        "AUDIT_SIGNING_KEY_ID must match [A-Za-z0-9._:-]{1,128}"
                    )
                self._loaded_signing_key = loaded_key
                self._loaded_key_id = key_id
                self._loaded_public_raw = raw_public
                self._loaded_public_b64 = base64.b64encode(raw_public).decode("ascii")
                self.signing_key = loaded_key
                self.public_key_raw = raw_public
                self.public_key_b64 = self._loaded_public_b64
                self.signing_key_id = key_id
            except Exception as exc:  # 密钥缺失/格式错误必须显式降级并置为 unhealthy
                self.signing_error = f"invalid audit signing key: {exc}"
                self._misconfigured = True
                self._set_last_error(self.signing_error)
                logger.warning("audit signing unavailable: %s", exc)
        raw_trusted = (
            signing_trusted_public_keys
            if signing_trusted_public_keys is not None
            else os.getenv("AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS", "")
        )
        raw_trusted_path = (
            signing_trusted_public_keys_path
            if signing_trusted_public_keys_path is not None
            else os.getenv("AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH", "")
        )
        try:
            if raw_trusted_path.strip():
                trusted_text = Path(raw_trusted_path.strip()).expanduser().read_text(encoding="utf-8")
            else:
                trusted_text = raw_trusted
            entries = _parse_trusted_public_key_entries(trusted_text)
            parsed_trusted: dict[str, tuple[bytes, str]] = {}
            for index, item in enumerate(entries, start=1):
                if isinstance(item, str):
                    public_text = item
                    provided_key_id = ""
                elif isinstance(item, dict):
                    public_text = item.get("public_key")
                    if not isinstance(public_text, str) or not public_text.strip():
                        raise ValueError(f"trusted public key #{index} requires public_key")
                    raw_provided = item.get("key_id", "")
                    if raw_provided is None:
                        raw_provided = ""
                    if not isinstance(raw_provided, str):
                        raise ValueError(f"trusted public key #{index} key_id must be a string")
                    provided_key_id = raw_provided
                else:
                    raise ValueError(f"trusted public key #{index} must be a string or object")
                loaded_public = _load_ed25519_public_key(public_text)
                raw_public, public_b64 = _ed25519_public_b64(loaded_public)
                if self.public_key_raw is not None and raw_public == self.public_key_raw:
                    continue  # 与当前签名密钥相同，无需重复信任
                trusted_id = provided_key_id.strip() or (
                    f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
                )
                if not _KEY_ID_RE.fullmatch(trusted_id):
                    raise ValueError(
                        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS key_id must match [A-Za-z0-9._:-]{1,128}"
                    )
                if self.signing_key_id is not None and trusted_id == self.signing_key_id:
                    raise ValueError(f"trusted public key conflicts with current signing key_id: {trusted_id}")
                existing = parsed_trusted.get(trusted_id)
                if existing is not None and existing[0] != raw_public:
                    raise ValueError(f"duplicate trusted key_id with different public key: {trusted_id}")
                parsed_trusted[trusted_id] = (raw_public, public_b64)
            self.trusted_public_keys = parsed_trusted
            self.trusted_key_ids = sorted(parsed_trusted)
        except Exception as exc:
            self.trust_store_error = f"invalid audit trusted public keys: {exc}"
            self._misconfigured = True
            self._set_last_error(self.trust_store_error)
            logger.warning("audit trusted public keys unavailable: %s", exc)
        raw_revoked = (
            signing_revoked_key_ids
            if signing_revoked_key_ids is not None
            else os.getenv("AUDIT_SIGNING_REVOKED_KEY_IDS", "")
        )
        try:
            parsed_revoked = _parse_revoked_key_ids(raw_revoked)
            self._static_revoked_key_ids = parsed_revoked
            self.revoked_key_ids = sorted(parsed_revoked)
            revoked_current = (
                self._loaded_key_id is not None and self._loaded_key_id in parsed_revoked
            )
            if revoked_current:
                revoked_id = self._loaded_key_id
                # 当前签名密钥被吊销：停止签名并失败关闭（不静默改用未签名导出）
                self.signing_key = None
                self.public_key_raw = None
                self.public_key_b64 = None
                self.signing_key_id = None
                self.signing_error = f"audit signing key revoked: {revoked_id}"
                self.revoked_store_error = (
                    f"invalid audit revoked key ids: current signing key_id is revoked: {revoked_id}"
                )
                self._misconfigured = True
                self._set_last_error(self.revoked_store_error)
                logger.warning("audit signing key revoked: %s", revoked_id)
        except Exception as exc:
            self.revoked_store_error = f"invalid audit revoked key ids: {exc}"
            self._misconfigured = True
            self._set_last_error(self.revoked_store_error)
            logger.warning("audit revoked key ids unavailable: %s", exc)
        raw_revocation_list_path = (
            signing_revocation_list_path
            if signing_revocation_list_path is not None
            else os.getenv("AUDIT_SIGNING_REVOCATION_LIST_PATH", "")
        )
        raw_revocation_public = (
            signing_revocation_public_key
            if signing_revocation_public_key is not None
            else os.getenv("AUDIT_SIGNING_REVOCATION_PUBLIC_KEY", "")
        )
        raw_revocation_public_path = (
            signing_revocation_public_key_path
            if signing_revocation_public_key_path is not None
            else os.getenv("AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH", "")
        )
        if raw_revocation_list_path.strip():
            self.revocation_list_path = Path(raw_revocation_list_path.strip()).expanduser()
            try:
                if raw_revocation_public_path.strip():
                    revocation_public_text = Path(
                        raw_revocation_public_path.strip()
                    ).expanduser().read_text(encoding="utf-8")
                else:
                    revocation_public_text = raw_revocation_public
                if not revocation_public_text.strip():
                    raise ValueError(
                        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY or _PATH is required "
                        "when AUDIT_SIGNING_REVOCATION_LIST_PATH is configured"
                    )
                authority_key = _load_ed25519_public_key(revocation_public_text)
                raw_authority, _ = _ed25519_public_b64(authority_key)
                self.revocation_authority_public_key = authority_key
                self.revocation_list_authority_key_id = (
                    f"ed25519:{hashlib.sha256(raw_authority).hexdigest()[:16]}"
                )
            except Exception as exc:
                self.revocation_list_error = f"invalid audit revocation list: {exc}"
                self._revocation_error_state = ("config",)
                self._set_last_error(self.revocation_list_error)
                logger.warning("audit revocation list unavailable: %s", exc)
            if self.revocation_authority_public_key is not None:
                with self._crypto_lock:
                    self._refresh_revocation_list_locked(force=True)
        self._lock_path = (
            self.path.with_name(self.path.name + ".lock") if self.path is not None else None
        )
        if self.path is None and self.fail_closed:
            self._misconfigured = True
            self._set_last_error("AUDIT_FAIL_CLOSED requires AUDIT_LOG_PATH")
            logger.warning("audit fail-closed ineffective: %s", self.last_error)
        if self.path is not None and self.anchor_path is not None:
            try:
                if self.anchor_path.resolve() == self.path.resolve():
                    self._misconfigured = True
                    self._set_last_error("AUDIT_ANCHOR_PATH must differ from AUDIT_LOG_PATH")
                    logger.warning("audit anchor disabled: %s", self.last_error)
                    self.anchor_path = None
            except OSError:
                pass
        if self.anchor_history_path is not None:
            if self.anchor_path is None:
                self.anchor_history_error = "AUDIT_ANCHOR_HISTORY_PATH requires AUDIT_ANCHOR_PATH"
                self._misconfigured = True
                self._set_last_error(self.anchor_history_error)
                logger.warning("audit anchor history disabled: %s", self.last_error)
            else:
                try:
                    resolved_history = self.anchor_history_path.resolve()
                    conflicts = resolved_history == self.anchor_path.resolve()
                    if self.path is not None and resolved_history == self.path.resolve():
                        conflicts = True
                    if conflicts:
                        self.anchor_history_error = (
                            "AUDIT_ANCHOR_HISTORY_PATH must differ from "
                            "AUDIT_LOG_PATH and AUDIT_ANCHOR_PATH"
                        )
                        self._misconfigured = True
                        self._set_last_error(self.anchor_history_error)
                        logger.warning("audit anchor history disabled: %s", self.last_error)
                except OSError:
                    pass
        if self.retention_manifest_path is not None:
            try:
                resolved_manifest = self.retention_manifest_path.resolve()
                conflicts = False
                for other in (self.anchor_path, self.anchor_history_path):
                    if other is not None and other.resolve() == resolved_manifest:
                        conflicts = True
                if conflicts:
                    self.retention_error = (
                        "audit retention manifest path conflicts with "
                        "AUDIT_ANCHOR_PATH or AUDIT_ANCHOR_HISTORY_PATH"
                    )
                    self._misconfigured = True
                    self._set_last_error(self.retention_error)
                    logger.warning("audit retention misconfigured: %s", self.last_error)
            except OSError:
                pass
        if self.path is not None and self.retention_max_bytes > 0 and self.retention_error is None:
            if self.max_bytes <= 0:
                self.retention_error = (
                    "AUDIT_RETENTION_MAX_BYTES requires AUDIT_MAX_BYTES > 0"
                )
                self._misconfigured = True
                self._set_last_error(self.retention_error)
                logger.warning("audit retention misconfigured: %s", self.last_error)
            elif self.retention_max_bytes < self.max_bytes:
                self.retention_error = (
                    "AUDIT_RETENTION_MAX_BYTES must be at least AUDIT_MAX_BYTES"
                )
                self._misconfigured = True
                self._set_last_error(self.retention_error)
                logger.warning("audit retention misconfigured: %s", self.last_error)
        if (
            self.path is not None
            and self.retention_max_age_seconds > 0
            and self.retention_error is None
            and self.max_bytes <= 0
        ):
            self.retention_error = (
                "AUDIT_RETENTION_MAX_AGE_SECONDS requires AUDIT_MAX_BYTES > 0"
            )
            self._misconfigured = True
            self._set_last_error(self.retention_error)
            logger.warning("audit retention misconfigured: %s", self.last_error)
        if self.path is not None:
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                self.enabled = True
            except OSError as exc:
                self._misconfigured = True
                self._set_last_error(str(exc))
                logger.warning("audit log disabled: %s", exc)

    def _set_last_error(self, message: str) -> None:
        with self._stats_lock:
            self.last_error = message
            self.last_error_at = utc_now()

    def _note_failure(self, message: str, *, kind: str = "write") -> int:
        with self._stats_lock:
            if kind == "anchor":
                self.anchor_failures += 1
            else:
                self.write_failures += 1
            self.consecutive_failures += 1
            self.last_error = message
            self.last_error_at = utc_now()
            return self.consecutive_failures

    def _set_revocation_error(self, message: str, state_key: Any) -> None:
        changed = self.revocation_list_error != message or self._revocation_error_state != state_key
        self.revocation_list_error = message
        self._revocation_error_state = state_key
        if changed:
            self._set_last_error(message)
            logger.warning("audit revocation list unavailable: %s", message)

    def _update_effective_revoked(self) -> None:
        self.revoked_key_ids = sorted(
            set(self._static_revoked_key_ids) | set(self._crl_revoked_key_ids)
        )

    def _apply_loaded_signing_state(self) -> None:
        """按当前静态吊销与 CRL 的并集重新计算可用签名密钥；保留已加载私钥供热恢复。"""
        if self._loaded_key_id is None:
            return
        revoked = (
            self._loaded_key_id in self._static_revoked_key_ids
            or self._loaded_key_id in self._crl_revoked_key_ids
        )
        if revoked:
            self.signing_key = None
            self.public_key_raw = None
            self.public_key_b64 = None
            self.signing_key_id = None
            self.signing_error = f"audit signing key revoked: {self._loaded_key_id}"
        else:
            self.signing_key = self._loaded_signing_key
            self.public_key_raw = self._loaded_public_raw
            self.public_key_b64 = self._loaded_public_b64
            self.signing_key_id = self._loaded_key_id
            self.signing_error = None

    def _check_revocation_expiry_locked(self) -> None:
        if self._revocation_next_update_dt is None:
            return
        now = datetime.now(timezone.utc)
        if now > self._revocation_next_update_dt:
            self._set_revocation_error(
                "invalid audit revocation list: revocation list expired at "
                f"{self.revocation_list_next_update}",
                ("expired", self.revocation_list_next_update),
            )
            return
        if self.revocation_list_error and self.revocation_list_error.startswith(
            "invalid audit revocation list: revocation list expired"
        ):
            self.revocation_list_error = None
            self._revocation_error_state = None
            if self._loaded_key_id is not None and self._loaded_key_id in self._crl_revoked_key_ids:
                self._set_revocation_error(
                    "invalid audit revocation list: current signing key_id is revoked: "
                    f"{self._loaded_key_id}",
                    ("current", self.revocation_list_version, self._loaded_key_id),
                )

    def _refresh_revocation_list_locked(self, force: bool = False) -> None:
        if self.revocation_list_path is None or self.revocation_authority_public_key is None:
            return
        path = self.revocation_list_path
        try:
            stat = path.stat()
            signature: Any = (
                stat.st_mtime_ns,
                stat.st_size,
                stat.st_ctime_ns,
                getattr(stat, "st_ino", 0),
            )
        except OSError as exc:
            missing_sig: Any = ("missing", str(exc))
            if force or missing_sig != self._revocation_stat_sig:
                self._revocation_stat_sig = missing_sig
                self._set_revocation_error(f"invalid audit revocation list: {exc}", missing_sig)
            return
        if not force and signature == self._revocation_stat_sig:
            self._check_revocation_expiry_locked()
            return
        try:
            raw_bytes = path.read_bytes()
            parsed = _parse_signed_revocation_list(
                raw_bytes.decode("utf-8"), self.revocation_authority_public_key
            )
            digest = hashlib.sha256(raw_bytes).hexdigest()
            current_version = self.revocation_list_version
            if current_version is not None:
                if parsed["version"] < current_version:
                    raise ValueError(
                        f"revocation list version rollback: {parsed['version']} < {current_version}"
                    )
                if parsed["version"] == current_version:
                    if digest != self.revocation_list_sha256:
                        raise ValueError(
                            f"revocation list version conflict: crl_version {parsed['version']} "
                            "already loaded with different content"
                        )
                    self._revocation_stat_sig = signature
                    self._check_revocation_expiry_locked()
                    return
            self._revocation_stat_sig = signature
            self.revocation_list_version = parsed["version"]
            self.revocation_list_issued_at = parsed["issued_at"]
            self.revocation_list_next_update = parsed["next_update"]
            self._revocation_next_update_dt = parsed["next_update_dt"]
            self._crl_revoked_key_ids = parsed["revoked_key_ids"]
            self.revocation_list_sha256 = digest
            self.revocation_list_load_count += 1
            self._update_effective_revoked()
            self._apply_loaded_signing_state()
            self.revocation_list_error = None
            self._revocation_error_state = None
            if self._loaded_key_id is not None and self._loaded_key_id in self._crl_revoked_key_ids:
                self._set_revocation_error(
                    "invalid audit revocation list: current signing key_id is revoked: "
                    f"{self._loaded_key_id}",
                    ("current", self.revocation_list_version, self._loaded_key_id),
                )
            self._check_revocation_expiry_locked()
            logger.info(
                "audit revocation list loaded: version=%s revoked=%d loads=%d",
                self.revocation_list_version,
                len(self._crl_revoked_key_ids),
                self.revocation_list_load_count,
            )
        except Exception as exc:
            self._revocation_stat_sig = signature
            self._set_revocation_error(f"invalid audit revocation list: {exc}", signature)

    def refresh_revocation_list(self, *, nonblocking: bool = False) -> None:
        """检测签名吊销列表文件变更并热重载；未配置时为空操作。

        status/health 路径使用 nonblocking=True：当审计线程持 _crypto_lock 阻塞在
        文件锁/慢 I/O 上时跳过本轮刷新，避免看门狗观测接口一起被阻塞。
        """
        if self.revocation_list_path is None or self.revocation_authority_public_key is None:
            return
        if nonblocking:
            if not self._crypto_lock.acquire(blocking=False):
                return
            try:
                self._refresh_revocation_list_locked()
            finally:
                self._crypto_lock.release()
            return
        with self._crypto_lock:
            self._refresh_revocation_list_locked()

    @property
    def algorithm(self) -> str:
        return "hmac-sha256" if self.hmac_key else "sha256"

    @property
    def signature_algorithm(self) -> str:
        if self.signing_requested or self.signing_key is not None:
            return "ed25519"
        if self.hmac_key:
            return "hmac-sha256"
        return "none"

    def _is_healthy(
        self,
        consecutive_failures: int,
        *,
        disk_low: bool = False,
        auto_retention_degraded: bool = False,
    ) -> bool:
        if self._misconfigured or self.revocation_list_error:
            return False
        if self.startup_retention_error:
            return False
        if self.manual_retention_error:
            return False
        if self.auto_retention_error:
            return False
        if auto_retention_degraded:
            return False
        if self.path is None:
            return True
        if not self.enabled:
            return False
        if disk_low:
            return False
        return consecutive_failures == 0

    def _current_disk_free_bytes(self) -> int | None:
        if not self.enabled or self.path is None:
            return None
        try:
            return int(shutil.disk_usage(self.path.parent).free)
        except OSError:
            return None

    @property
    def dir_fsync_enabled(self) -> bool:
        """当前平台与配置下是否实际执行父目录 fsync（POSIX 且 AUDIT_FSYNC 开启）。"""
        return bool(self.fsync and _directory_fsync_supported())

    def status(self) -> dict[str, Any]:
        """返回进程内审计运行时状态（不含路径与密钥，不扫描审计日志）。"""
        self.refresh_revocation_list(nonblocking=True)
        if self.auto_retention_control_path is not None:
            self._sync_auto_retention_control_from_file()
        disk_free_bytes: int | None = None
        disk_low = False
        if self.enabled and self.path is not None:
            disk_free_bytes = self._current_disk_free_bytes()
            if self.min_free_bytes > 0:
                disk_low = disk_free_bytes is None or disk_free_bytes < self.min_free_bytes
        with self._stats_lock:
            consecutive_failures = self.consecutive_failures
            records_written = self.records_written
            write_failures = self.write_failures
            anchor_writes = self.anchor_writes
            anchor_failures = self.anchor_failures
            last_error = self.last_error
            last_error_at = self.last_error_at
            startup_verify_performed = self.startup_verify_performed
            startup_verify_valid = self.startup_verify_valid
            startup_verify_checked_at = self.startup_verify_checked_at
            startup_verify_checked_lines = self.startup_verify_checked_lines
            startup_verify_segments = self.startup_verify_segments
            startup_verify_first_seq = self.startup_verify_first_seq
            startup_verify_last_seq = self.startup_verify_last_seq
            startup_verify_error = self.startup_verify_error
            startup_disk_checked = self.startup_disk_checked
            startup_disk_free_bytes = self.startup_disk_free_bytes
            startup_disk_low = self.startup_disk_low
            startup_retention_checked = self.startup_retention_checked
            startup_retention_checked_at = self.startup_retention_checked_at
            startup_retention_pruned_segments = self.startup_retention_pruned_segments
            startup_retention_pruned_bytes = self.startup_retention_pruned_bytes
            startup_retention_manifest_updated = self.startup_retention_manifest_updated
            startup_retention_error = self.startup_retention_error
            manual_retention_checked = self.manual_retention_checked
            manual_retention_checked_at = self.manual_retention_checked_at
            manual_retention_pruned_segments = self.manual_retention_pruned_segments
            manual_retention_pruned_bytes = self.manual_retention_pruned_bytes
            manual_retention_manifest_updated = self.manual_retention_manifest_updated
            manual_retention_error = self.manual_retention_error
            auto_retention_runs = self.auto_retention_runs
            auto_retention_failures = self.auto_retention_failures
            auto_retention_consecutive_failures = self.auto_retention_consecutive_failures
            auto_retention_checked = self.auto_retention_checked
            auto_retention_checked_at = self.auto_retention_checked_at
            auto_retention_succeeded_at = self.auto_retention_succeeded_at
            auto_retention_changed = self.auto_retention_changed
            auto_retention_pruned_segments = self.auto_retention_pruned_segments
            auto_retention_pruned_bytes = self.auto_retention_pruned_bytes
            auto_retention_manifest_updated = self.auto_retention_manifest_updated
            auto_retention_manifest_updates = self.auto_retention_manifest_updates
            auto_retention_error = self.auto_retention_error
            auto_retention_scheduler_started_at = self.auto_retention_scheduler_started_at
            auto_retention_last_started_at = self.auto_retention_last_started_at
            auto_retention_last_duration_seconds = self.auto_retention_last_duration_seconds
            auto_retention_lock_timeouts = self.auto_retention_lock_timeouts
            auto_retention_last_lock_wait_seconds = self.auto_retention_last_lock_wait_seconds
            auto_retention_last_crypto_lock_wait_seconds = (
                self.auto_retention_last_crypto_lock_wait_seconds
            )
            auto_retention_last_instance_lock_wait_seconds = (
                self.auto_retention_last_instance_lock_wait_seconds
            )
            auto_retention_last_file_lock_wait_seconds = (
                self.auto_retention_last_file_lock_wait_seconds
            )
            auto_retention_last_jitter_seconds = self.auto_retention_last_jitter_seconds
            auto_retention_recoveries = self.auto_retention_recoveries
            auto_retention_last_failure_at = self.auto_retention_last_failure_at
            auto_retention_last_failure_error = self.auto_retention_last_failure_error
            auto_retention_paused = self.auto_retention_paused
            auto_retention_paused_at = self.auto_retention_paused_at
            auto_retention_last_resumed_at = self.auto_retention_last_resumed_at
            auto_retention_pauses = self.auto_retention_pauses
            auto_retention_resumes = self.auto_retention_resumes
            auto_retention_control_sequence = self._auto_retention_control_applied_seq
            auto_retention_control_sync_errors = self.auto_retention_control_sync_errors
            auto_retention_control_last_sync_error = (
                self.auto_retention_control_last_sync_error
            )
            auto_retention_control_signed = self._auto_retention_control_signed
            auto_retention_control_signature_key_id = (
                self._auto_retention_control_signature_key_id
            )
            auto_retention_control_anchor_sequence = (
                self._auto_retention_control_anchor_sequence
            )
            auto_retention_control_anchor_hash = (
                self._auto_retention_control_anchor_hash
            )
            auto_retention_control_anchor_entries = (
                self._auto_retention_control_anchor_entries
            )
            auto_retention_control_witness_sequence = (
                self._auto_retention_control_witness_sequence
            )
            auto_retention_control_witness_hash = (
                self._auto_retention_control_witness_hash
            )
            auto_retention_control_witness_entries = (
                self._auto_retention_control_witness_entries
            )
            auto_retention_control_witness_pin_sequence = (
                self._auto_retention_control_witness_pin_sequence
            )
            auto_retention_control_witness_pin_hash = (
                self._auto_retention_control_witness_pin_hash
            )
            auto_retention_control_witness_pin_entries = (
                self._auto_retention_control_witness_pin_entries
            )
            auto_retention_recent_runs = [
                dict(item) for item in reversed(self._auto_retention_history)
            ]
            auto_retention_next_run_at = self._auto_retention_next_run_at
            auto_retention_next_run_monotonic = self._auto_retention_next_run_monotonic
            auto_retention_next_delay_seconds = self._auto_retention_next_delay_seconds
            auto_retention_backoff_active = self._auto_retention_backoff_active
            auto_retention_started = self._auto_retention_started
            retention_pruned_segments = self.retention_pruned_segments
            retention_pruned_bytes = self.retention_pruned_bytes
        auto_expected = bool(
            self.auto_retention_interval_seconds > 0
            and self.path is not None
            and self.enabled
        )
        with self._auto_retention_lock:
            auto_running = bool(
                self._auto_retention_thread is not None
                and self._auto_retention_thread.is_alive()
            )
        auto_overdue = bool(
            auto_expected
            and auto_retention_started
            and not auto_retention_paused
            and auto_retention_next_run_monotonic is not None
            and time.monotonic()
            > auto_retention_next_run_monotonic
            + self.auto_retention_overdue_grace_seconds
        )
        auto_degraded = bool(
            auto_expected
            and auto_retention_started
            and (not auto_running or auto_overdue)
        )
        retention_archived_bytes: int | None = 0
        if self.enabled and self.path is not None:
            try:
                retention_archived_bytes = sum(
                    path.stat().st_size for path in self._segment_paths()
                )
            except OSError:
                retention_archived_bytes = None
        retention_manifest_exists = bool(
            self.retention_manifest_path is not None
            and self.retention_manifest_path.exists()
        )
        retention_over_age = False
        if (
            self.retention_max_age_seconds > 0
            and self.enabled
            and self.path is not None
        ):
            segments = self._segment_paths()
            if segments:
                try:
                    newest_mtime = segments[-1].stat().st_mtime
                    retention_over_age = (
                        time.time() - newest_mtime
                    ) > self.retention_max_age_seconds
                except OSError:
                    retention_over_age = False
        return {
            "enabled": self.enabled,
            "configured": self.path is not None,
            "healthy": self._is_healthy(
                consecutive_failures,
                disk_low=disk_low,
                auto_retention_degraded=auto_degraded,
            ),
            "fail_closed": self.fail_closed,
            "algorithm": self.algorithm,
            "signature_algorithm": self.signature_algorithm,
            "signing_configured": self.signing_key is not None,
            "signing_key_id": self.signing_key_id,
            "trusted_public_key_count": len(self.trusted_public_keys),
            "trusted_key_ids": list(self.trusted_key_ids),
            "revoked_key_count": len(self.revoked_key_ids),
            "revoked_key_ids": list(self.revoked_key_ids),
            "revocation_list_configured": self.revocation_list_path is not None,
            "revocation_list_version": self.revocation_list_version,
            "revocation_list_issued_at": self.revocation_list_issued_at,
            "revocation_list_next_update": self.revocation_list_next_update,
            "revocation_list_sha256": self.revocation_list_sha256,
            "revocation_list_authority_key_id": self.revocation_list_authority_key_id,
            "revocation_list_load_count": self.revocation_list_load_count,
            "revocation_list_error": self.revocation_list_error,
            "hmac_configured": bool(self.hmac_key),
            "anchor_configured": self.anchor_path is not None,
            "anchor_history_configured": self.anchor_history_path is not None,
            "max_bytes": self.max_bytes,
            "min_free_bytes": self.min_free_bytes,
            "fsync_enabled": self.fsync,
            "dir_fsync_enabled": self.dir_fsync_enabled,
            "retention_segments": self.retention_segments,
            "retention_max_bytes": self.retention_max_bytes,
            "retention_max_age_seconds": self.retention_max_age_seconds,
            "retention_enabled": self._retention_policy_enabled(),
            "retention_manifest_configured": self.retention_manifest_path is not None,
            "retention_manifest_exists": retention_manifest_exists,
            "retention_retained_bytes": retention_archived_bytes,
            "retention_over_budget": bool(
                self.retention_max_bytes > 0
                and retention_archived_bytes is not None
                and retention_archived_bytes > self.retention_max_bytes
            ),
            "retention_over_age": retention_over_age,
            "retention_pruned_segments": retention_pruned_segments,
            "retention_pruned_bytes": retention_pruned_bytes,
            "retention_error": self.retention_error,
            "disk_free_bytes": disk_free_bytes,
            "disk_low": disk_low,
            "records_written": records_written,
            "write_failures": write_failures,
            "anchor_writes": anchor_writes,
            "anchor_failures": anchor_failures,
            "consecutive_failures": consecutive_failures,
            "startup_verify_enabled": self.startup_verify_enabled,
            "startup_verify_performed": startup_verify_performed,
            "startup_verify_valid": startup_verify_valid,
            "startup_verify_checked_at": startup_verify_checked_at,
            "startup_verify_checked_lines": startup_verify_checked_lines,
            "startup_verify_segments": startup_verify_segments,
            "startup_verify_first_seq": startup_verify_first_seq,
            "startup_verify_last_seq": startup_verify_last_seq,
            "startup_verify_error": startup_verify_error,
            "startup_disk_checked": startup_disk_checked,
            "startup_disk_free_bytes": startup_disk_free_bytes,
            "startup_disk_low": startup_disk_low,
            "startup_retention_checked": startup_retention_checked,
            "startup_retention_checked_at": startup_retention_checked_at,
            "startup_retention_pruned_segments": startup_retention_pruned_segments,
            "startup_retention_pruned_bytes": startup_retention_pruned_bytes,
            "startup_retention_manifest_updated": startup_retention_manifest_updated,
            "startup_retention_error": startup_retention_error,
            "manual_retention_checked": manual_retention_checked,
            "manual_retention_checked_at": manual_retention_checked_at,
            "manual_retention_pruned_segments": manual_retention_pruned_segments,
            "manual_retention_pruned_bytes": manual_retention_pruned_bytes,
            "manual_retention_manifest_updated": manual_retention_manifest_updated,
            "manual_retention_error": manual_retention_error,
            "auto_retention_enabled": bool(self.auto_retention_interval_seconds > 0),
            "auto_retention_interval_seconds": self.auto_retention_interval_seconds,
            "auto_retention_jitter_seconds": self.auto_retention_jitter_seconds,
            "auto_retention_backoff_max_seconds": self.auto_retention_backoff_max_seconds,
            "auto_retention_scheduler_expected": auto_expected,
            "auto_retention_scheduler_running": auto_running,
            "auto_retention_scheduler_degraded": auto_degraded,
            "auto_retention_paused": auto_retention_paused,
            "auto_retention_paused_at": auto_retention_paused_at,
            "auto_retention_last_resumed_at": auto_retention_last_resumed_at,
            "auto_retention_pauses": auto_retention_pauses,
            "auto_retention_resumes": auto_retention_resumes,
            "auto_retention_control_shared": self.auto_retention_control_path is not None,
            "auto_retention_control_sequence": auto_retention_control_sequence,
            "auto_retention_control_sync_errors": auto_retention_control_sync_errors,
            "auto_retention_control_last_sync_error": auto_retention_control_last_sync_error,
            "auto_retention_control_signature_required": (
                self._auto_retention_control_signature_required()
            ),
            "auto_retention_control_signed": auto_retention_control_signed,
            "auto_retention_control_signature_key_id": (
                auto_retention_control_signature_key_id
            ),
            "auto_retention_control_anchor_configured": (
                self.auto_retention_control_anchor_path is not None
            ),
            "auto_retention_control_anchor_sequence": (
                auto_retention_control_anchor_sequence
            ),
            "auto_retention_control_anchor_hash": auto_retention_control_anchor_hash,
            "auto_retention_control_anchor_entries": (
                auto_retention_control_anchor_entries
            ),
            "auto_retention_control_witness_configured": (
                self.auto_retention_control_witness_path is not None
            ),
            "auto_retention_control_witness_sequence": (
                auto_retention_control_witness_sequence
            ),
            "auto_retention_control_witness_hash": (
                auto_retention_control_witness_hash
            ),
            "auto_retention_control_witness_entries": (
                auto_retention_control_witness_entries
            ),
            "auto_retention_control_witness_pin_configured": (
                self.auto_retention_control_witness_pin_path is not None
            ),
            "auto_retention_control_witness_pin_sequence": (
                auto_retention_control_witness_pin_sequence
            ),
            "auto_retention_control_witness_pin_hash": (
                auto_retention_control_witness_pin_hash
            ),
            "auto_retention_control_witness_pin_entries": (
                auto_retention_control_witness_pin_entries
            ),
            "auto_retention_control_witness_pin_lag_entries": (
                max(
                    0,
                    auto_retention_control_anchor_entries
                    - auto_retention_control_witness_pin_entries,
                )
                if auto_retention_control_witness_pin_entries > 0
                else 0
            ),
            "auto_retention_scheduler_started_at": auto_retention_scheduler_started_at,
            "auto_retention_overdue": auto_overdue,
            "auto_retention_overdue_grace_seconds": self.auto_retention_overdue_grace_seconds,
            "auto_retention_last_started_at": auto_retention_last_started_at,
            "auto_retention_last_duration_seconds": auto_retention_last_duration_seconds,
            "auto_retention_lock_timeout_seconds": self.auto_retention_lock_timeout_seconds,
            "auto_retention_lock_timeouts": auto_retention_lock_timeouts,
            "auto_retention_last_lock_wait_seconds": auto_retention_last_lock_wait_seconds,
            "auto_retention_last_crypto_lock_wait_seconds": auto_retention_last_crypto_lock_wait_seconds,
            "auto_retention_last_instance_lock_wait_seconds": auto_retention_last_instance_lock_wait_seconds,
            "auto_retention_last_file_lock_wait_seconds": auto_retention_last_file_lock_wait_seconds,
            "auto_retention_last_jitter_seconds": auto_retention_last_jitter_seconds,
            "auto_retention_history_size": self.auto_retention_history_size,
            "auto_retention_recent_runs": auto_retention_recent_runs,
            "auto_retention_recoveries": auto_retention_recoveries,
            "auto_retention_last_failure_at": auto_retention_last_failure_at,
            "auto_retention_last_failure_error": auto_retention_last_failure_error,
            "auto_retention_next_run_at": auto_retention_next_run_at,
            "auto_retention_next_delay_seconds": auto_retention_next_delay_seconds,
            "auto_retention_backoff_active": auto_retention_backoff_active,
            "auto_retention_runs": auto_retention_runs,
            "auto_retention_failures": auto_retention_failures,
            "auto_retention_consecutive_failures": auto_retention_consecutive_failures,
            "auto_retention_checked": auto_retention_checked,
            "auto_retention_checked_at": auto_retention_checked_at,
            "auto_retention_succeeded_at": auto_retention_succeeded_at,
            "auto_retention_changed": auto_retention_changed,
            "auto_retention_pruned_segments": auto_retention_pruned_segments,
            "auto_retention_pruned_bytes": auto_retention_pruned_bytes,
            "auto_retention_manifest_updated": auto_retention_manifest_updated,
            "auto_retention_manifest_updates": auto_retention_manifest_updates,
            "auto_retention_error": auto_retention_error,
            "last_error": last_error,
            "last_error_at": last_error_at,
        }

    def health(self) -> dict[str, Any]:
        """供 /healthz 使用的精简状态，不暴露错误详情与配置路径。"""
        current = self.status()
        return {
            "enabled": current["enabled"],
            "configured": current["configured"],
            "healthy": current["healthy"],
            "fail_closed": current["fail_closed"],
        }

    def _segment_paths(self) -> list[Path]:
        """返回按轮转序号升序归档段（audit.jsonl.00000001 为最旧段）。"""
        if self.path is None:
            return []
        pattern = re.compile(re.escape(f"{self.path.name}.") + r"(\d{8})")
        items: list[tuple[int, Path]] = []
        try:
            for candidate in self.path.parent.iterdir():
                if not candidate.is_file():
                    continue
                match = pattern.fullmatch(candidate.name)
                if match:
                    items.append((int(match.group(1)), candidate))
        except OSError:
            return []
        items.sort(key=lambda pair: pair[0])
        return [candidate for _, candidate in items]

    def _next_segment_path(self) -> Path:
        assert self.path is not None
        segments = self._segment_paths()
        next_index = 1
        if segments:
            suffix = segments[-1].name.rsplit(".", 1)[-1]
            next_index = int(suffix) + 1 if suffix.isdigit() else len(segments) + 1
        return self.path.with_name(f"{self.path.name}.{next_index:08d}")

    def _last_chain_entry(self) -> dict[str, Any] | None:
        """读取当前文件末尾的链状态；当前文件为空/缺失时回退到最新归档段。"""
        if self.path is None:
            return None
        last_line = _read_last_nonempty_line(self.path)
        if not last_line:
            segments = self._segment_paths()
            if segments:
                last_line = _read_last_nonempty_line(segments[-1])
        if not last_line:
            return None
        try:
            entry = json.loads(last_line)
        except json.JSONDecodeError:
            return None
        if (
            isinstance(entry, dict)
            and _is_seq(entry.get("seq"))
            and _is_hex64(entry.get("prev_hash"))
            and _is_hex64(entry.get("entry_hash"))
        ):
            return entry
        return None

    def _retention_policy_enabled(self) -> bool:
        return bool(
            self.retention_segments > 0
            or self.retention_max_bytes > 0
            or self.retention_max_age_seconds > 0
        )

    def _evaluate_retention_manifest(
        self,
        *,
        exists: bool,
        raw: str | None,
        read_error: str | None,
    ) -> dict[str, Any]:
        """校验审计归档保留清单（结构与签名）；返回可并入 verify 报告的摘要。"""
        policy_enabled = self._retention_policy_enabled()
        info: dict[str, Any] = {
            "configured": bool(policy_enabled or exists),
            "policy_segments": self.retention_segments,
            "policy_max_bytes": self.retention_max_bytes,
            "policy_max_age_seconds": self.retention_max_age_seconds,
            "manifest_exists": exists,
            "version": None,
            "algorithm": None,
            "valid": None,
            "retained_from_seq": None,
            "retained_from_prev_hash": None,
            "active_segments": [],
            "manifest_policy_segments": None,
            "manifest_policy_max_bytes": None,
            "retained_bytes": None,
            "manifest_policy_max_age_seconds": None,
            "reason": "disabled",
        }
        if self.retention_manifest_path is None:
            info["valid"] = None if not policy_enabled else False
            info["reason"] = "disabled" if not policy_enabled else "audit path not configured"
            return info
        if read_error:
            info["valid"] = False
            info["reason"] = "retention manifest read failed"
            return info
        if not exists:
            if policy_enabled:
                info["valid"] = True
                info["reason"] = "not created yet"
            else:
                info["valid"] = None
                info["reason"] = "disabled"
            return info
        self.refresh_revocation_list()
        if self.revocation_list_error:
            crl_current_revoked = bool(
                self._loaded_key_id is not None
                and self.revocation_list_error.endswith(
                    f"current signing key_id is revoked: {self._loaded_key_id}"
                )
            )
            if not crl_current_revoked:
                info["valid"] = False
                info["reason"] = "retention manifest revocation list invalid"
                return info
        try:
            manifest = json.loads(raw or "")
        except json.JSONDecodeError:
            info["valid"] = False
            info["reason"] = "retention manifest invalid JSON"
            return info
        if not isinstance(manifest, dict):
            info["valid"] = False
            info["reason"] = "retention manifest malformed"
            return info
        if manifest.get("version") != 1:
            info["valid"] = False
            info["reason"] = "retention manifest unsupported version"
            return info
        if manifest.get("algorithm") != self.algorithm:
            info["valid"] = False
            info["reason"] = "retention manifest algorithm mismatch"
            return info
        retained_from_seq = manifest.get("retained_from_seq")
        retained_from_prev_hash = manifest.get("retained_from_prev_hash")
        active_segments = manifest.get("active_segments")
        if not _is_seq(retained_from_seq) or not _is_hex64(retained_from_prev_hash):
            info["valid"] = False
            info["reason"] = "retention manifest baseline malformed"
            return info
        if int(retained_from_seq) == 1 and retained_from_prev_hash != GENESIS_HASH:
            info["valid"] = False
            info["reason"] = "retention manifest genesis prev_hash mismatch"
            return info
        if not isinstance(active_segments, list) or not active_segments:
            info["valid"] = False
            info["reason"] = "retention manifest active_segments malformed"
            return info
        assert self.path is not None
        segment_pattern = re.compile(re.escape(f"{self.path.name}.") + r"(\d{8})")
        parsed_names: list[str] = []
        previous_index = -1
        for name in active_segments:
            if not isinstance(name, str):
                info["valid"] = False
                info["reason"] = "retention manifest active_segments malformed"
                return info
            match = segment_pattern.fullmatch(name)
            if match is None:
                info["valid"] = False
                info["reason"] = "retention manifest active_segments malformed"
                return info
            index = int(match.group(1))
            if index <= previous_index:
                info["valid"] = False
                info["reason"] = "retention manifest active_segments out of order"
                return info
            previous_index = index
            parsed_names.append(name)
        manifest_policy_segments: int | None = None
        if "policy_segments" in manifest:
            manifest_policy_segments = manifest.get("policy_segments")
            if not _is_nonnegative_int(manifest_policy_segments):
                info["valid"] = False
                info["reason"] = "retention manifest segment fields malformed"
                return info
        has_budget_fields = "policy_max_bytes" in manifest or "retained_bytes" in manifest
        manifest_policy_max_bytes: int | None = None
        retained_bytes: int | None = None
        if has_budget_fields:
            manifest_policy_max_bytes = manifest.get("policy_max_bytes")
            retained_bytes = manifest.get("retained_bytes")
            if not (
                _is_nonnegative_int(manifest_policy_max_bytes)
                and _is_nonnegative_int(retained_bytes)
            ):
                info["valid"] = False
                info["reason"] = "retention manifest budget fields malformed"
                return info
        manifest_policy_max_age_seconds: int | None = None
        if "policy_max_age_seconds" in manifest:
            manifest_policy_max_age_seconds = manifest.get("policy_max_age_seconds")
            if not _is_nonnegative_int(manifest_policy_max_age_seconds):
                info["valid"] = False
                info["reason"] = "retention manifest age fields malformed"
                return info
        manifest_sig_alg = manifest.get("signature_algorithm")
        manifest_key_id = manifest.get("key_id")
        manifest_public_key = manifest.get("public_key")
        if self.signing_key is not None or self.trusted_public_keys or manifest_sig_alg is not None:
            if manifest_sig_alg == "ed25519":
                if isinstance(manifest_key_id, str) and manifest_key_id in self.revoked_key_ids:
                    info["valid"] = False
                    info["reason"] = "retention manifest signing key revoked"
                    return info
                verify_key: Ed25519PublicKey | None = None
                expected_public_b64: str | None = None
                if self.signing_key is not None and manifest_key_id == self.signing_key_id:
                    verify_key = self.signing_key.public_key()
                    expected_public_b64 = self.public_key_b64
                elif isinstance(manifest_key_id, str) and manifest_key_id in self.trusted_public_keys:
                    trusted_raw, trusted_b64 = self.trusted_public_keys[manifest_key_id]
                    verify_key = Ed25519PublicKey.from_public_bytes(trusted_raw)
                    expected_public_b64 = trusted_b64
                else:
                    info["valid"] = False
                    info["reason"] = (
                        "retention manifest signing key mismatch"
                        if self.signing_key is not None
                        else "retention manifest signing key unavailable"
                    )
                    return info
                if (
                    isinstance(manifest_public_key, str)
                    and expected_public_b64 is not None
                    and manifest_public_key != expected_public_b64
                ):
                    info["valid"] = False
                    info["reason"] = "retention manifest public key mismatch"
                    return info
                if not _verify_ed25519_signature(manifest, manifest.get("signature"), verify_key):
                    info["valid"] = False
                    info["reason"] = "retention manifest signature invalid"
                    return info
            elif self.signing_key is not None:
                info["valid"] = False
                info["reason"] = "retention manifest signature algorithm mismatch"
                return info
            elif manifest_sig_alg is not None:
                info["valid"] = False
                info["reason"] = "retention manifest signing key unavailable"
                return info
            elif self.hmac_key:
                signature = manifest.get("signature")
                if not _is_hex64(signature):
                    info["valid"] = False
                    info["reason"] = "retention manifest signature missing"
                    return info
                expected_signature = _compute_anchor_signature(manifest, self.hmac_key)
                if not hmac.compare_digest(expected_signature, str(signature)):
                    info["valid"] = False
                    info["reason"] = "retention manifest signature invalid"
                    return info
        elif self.hmac_key:
            signature = manifest.get("signature")
            if not _is_hex64(signature):
                info["valid"] = False
                info["reason"] = "retention manifest signature missing"
                return info
            expected_signature = _compute_anchor_signature(manifest, self.hmac_key)
            if not hmac.compare_digest(expected_signature, str(signature)):
                info["valid"] = False
                info["reason"] = "retention manifest signature invalid"
                return info
        info["valid"] = True
        info["version"] = 1
        info["algorithm"] = self.algorithm
        info["retained_from_seq"] = int(retained_from_seq)
        info["retained_from_prev_hash"] = str(retained_from_prev_hash)
        info["active_segments"] = parsed_names
        info["manifest_policy_segments"] = manifest_policy_segments
        info["manifest_policy_max_bytes"] = manifest_policy_max_bytes
        info["retained_bytes"] = retained_bytes
        info["manifest_policy_max_age_seconds"] = manifest_policy_max_age_seconds
        info["reason"] = "ok"
        return info

    def _apply_retention_manifest_size_check(self, info: dict[str, Any]) -> dict[str, Any]:
        """清单带 retained_bytes 时核对活动归档段实际字节数，防止段文件被静默增删。"""
        if info.get("valid") is not True or self.path is None:
            return info
        retained_bytes = info.get("retained_bytes")
        if retained_bytes is None:
            return info
        total = 0
        for name in info.get("active_segments") or []:
            segment = self.path.with_name(str(name))
            if not segment.exists():
                return info
            try:
                total += segment.stat().st_size
            except OSError:
                info["valid"] = False
                info["reason"] = "retention active segment stat failed"
                return info
        if total != int(retained_bytes):
            info["valid"] = False
            info["reason"] = "retention active segments size mismatch"
        return info

    def _load_retention_manifest_info_locked(self) -> dict[str, Any]:
        assert self.retention_manifest_path is not None
        manifest_path = self.retention_manifest_path
        if not manifest_path.exists():
            return self._apply_retention_manifest_size_check(
                self._evaluate_retention_manifest(exists=False, raw=None, read_error=None)
            )
        try:
            raw = manifest_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return self._apply_retention_manifest_size_check(
                self._evaluate_retention_manifest(
                    exists=True, raw=None, read_error="read failed"
                )
            )
        return self._apply_retention_manifest_size_check(
            self._evaluate_retention_manifest(exists=True, raw=raw, read_error=None)
        )

    def _first_chained_entry(self, path: Path) -> dict[str, Any]:
        with path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                text = line.strip()
                if not text:
                    continue
                try:
                    entry = json.loads(text)
                except json.JSONDecodeError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if not {"seq", "prev_hash", "entry_hash"}.intersection(entry.keys()):
                    continue
                if (
                    not _is_seq(entry.get("seq"))
                    or not _is_hex64(entry.get("prev_hash"))
                    or not _is_hex64(entry.get("entry_hash"))
                ):
                    raise ValueError(
                        f"retention baseline segment has malformed first chained entry: {path.name}"
                    )
                return entry
        raise ValueError(f"retention baseline segment has no chained entry: {path.name}")

    def _write_retention_manifest_locked(self, manifest: dict[str, Any]) -> None:
        assert self.retention_manifest_path is not None
        document = dict(manifest)
        if self.signing_key is not None:
            document["signature_algorithm"] = "ed25519"
            document["key_id"] = self.signing_key_id
            document["public_key"] = self.public_key_b64
            document["signature"] = _compute_ed25519_signature(document, self.signing_key)
        elif self.signing_requested:
            raise ValueError(self.signing_error or "audit signing key unavailable")
        elif self.hmac_key:
            document["signature"] = _compute_anchor_signature(document, self.hmac_key)
        manifest_path = self.retention_manifest_path
        tmp_path = manifest_path.with_name(
            f".{manifest_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        manifest_dir_sync_error: OSError | None = None
        try:
            manifest_path.parent.mkdir(parents=True, exist_ok=True)
            with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(
                    json.dumps(document, ensure_ascii=False, separators=(",", ":")) + "\n"
                )
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, manifest_path)
            try:
                _fsync_directory(manifest_path.parent)
            except OSError as exc:
                manifest_dir_sync_error = OSError(
                    f"audit retention manifest directory fsync failed: {exc}"
                )
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise OSError(f"audit retention manifest write failed: {exc}") from exc
        if manifest_dir_sync_error is not None:
            raise manifest_dir_sync_error

    def _select_retention_paths(
        self,
        segment_paths: list[Path],
        *,
        retention_segments: int,
        retention_max_bytes: int,
        retention_max_age_seconds: int,
    ) -> list[Path]:
        """按段数、字节预算与年龄策略从归档段中选出保留段（最新段始终保留）。"""
        active_paths = list(segment_paths)
        if retention_segments > 0 and len(active_paths) > retention_segments:
            active_paths = active_paths[-retention_segments:]
        if retention_max_bytes > 0 and active_paths:
            selected: list[Path] = []
            selected_bytes = 0
            for path in reversed(active_paths):
                try:
                    size = path.stat().st_size
                except OSError as exc:
                    raise OSError(f"audit retention segment stat failed: {exc}") from exc
                if not selected:
                    selected.append(path)
                    selected_bytes += size
                    continue
                if selected_bytes + size <= retention_max_bytes:
                    selected.append(path)
                    selected_bytes += size
                    continue
                break
            active_paths = list(reversed(selected))
        if retention_max_age_seconds > 0 and active_paths:
            cutoff = time.time() - retention_max_age_seconds
            selected_age: list[Path] = []
            for path in reversed(active_paths):
                try:
                    mtime = path.stat().st_mtime
                except OSError as exc:
                    raise OSError(f"audit retention segment stat failed: {exc}") from exc
                if not selected_age:
                    selected_age.append(path)
                    continue
                if mtime < cutoff:
                    continue
                selected_age.append(path)
            active_paths = list(reversed(selected_age))
        return active_paths

    def _reconcile_retention_locked(self) -> bool:
        """在轮转、启动或发现清单与归档段不一致时更新保留清单并清理旧归档段。"""
        if self.path is None or self.retention_manifest_path is None:
            return False
        manifest_exists = self.retention_manifest_path.exists()
        if not manifest_exists and not self._retention_policy_enabled():
            return False
        existing_names: list[str] = []
        info: dict[str, Any] | None = None
        if manifest_exists:
            info = self._load_retention_manifest_info_locked()
            if info.get("valid") is not True:
                raise ValueError(
                    f"retention manifest invalid: {info.get('reason') or 'unknown error'}"
                )
            existing_names = list(info.get("active_segments") or [])
            for name in existing_names:
                if not self.path.with_name(name).exists():
                    raise OSError(f"retention manifest active segment missing: {name}")
        segment_paths = self._segment_paths()
        if not segment_paths:
            if manifest_exists and existing_names:
                raise OSError("retention manifest active segments are missing on disk")
            return False
        keep_paths = self._select_retention_paths(
            segment_paths,
            retention_segments=self.retention_segments,
            retention_max_bytes=self.retention_max_bytes,
            retention_max_age_seconds=self.retention_max_age_seconds,
        )
        if not keep_paths:
            return False
        keep_names = {path.name for path in keep_paths}
        prune_paths = [path for path in segment_paths if path.name not in keep_names]
        retained_bytes = 0
        for path in keep_paths:
            try:
                retained_bytes += path.stat().st_size
            except OSError as exc:
                raise OSError(f"audit retention segment stat failed: {exc}") from exc
        first_entry = self._first_chained_entry(keep_paths[0])
        baseline_seq = int(first_entry["seq"])
        baseline_prev_hash = str(first_entry["prev_hash"])
        keep_name_list = [path.name for path in keep_paths]
        manifest_changed = (
            not manifest_exists
            or info is None
            or bool(prune_paths)
            or info.get("active_segments") != keep_name_list
            or info.get("manifest_policy_segments") != self.retention_segments
            or info.get("manifest_policy_max_bytes") != self.retention_max_bytes
            or info.get("retained_bytes") != retained_bytes
            or info.get("manifest_policy_max_age_seconds")
            != self.retention_max_age_seconds
            or info.get("retained_from_seq") != baseline_seq
            or info.get("retained_from_prev_hash") != baseline_prev_hash
        )
        if not manifest_changed:
            return False
        manifest = {
            "version": 1,
            "algorithm": self.algorithm,
            "retained_from_seq": baseline_seq,
            "retained_from_prev_hash": baseline_prev_hash,
            "active_segments": keep_name_list,
            "policy_segments": self.retention_segments,
            "policy_max_bytes": self.retention_max_bytes,
            "retained_bytes": retained_bytes,
            "policy_max_age_seconds": self.retention_max_age_seconds,
            "updated_at": utc_now(),
        }
        self._write_retention_manifest_locked(manifest)
        removed = 0
        removed_bytes = 0
        for path in prune_paths:
            try:
                size = path.stat().st_size
            except FileNotFoundError:
                continue
            except OSError:
                size = 0
            try:
                path.unlink()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise OSError(f"audit retention prune failed: {exc}") from exc
            removed += 1
            removed_bytes += size
        if self.fsync:
            try:
                _fsync_directory(self.path.parent)
            except OSError as exc:
                raise OSError(f"audit retention prune directory fsync failed: {exc}") from exc
        if removed or removed_bytes:
            with self._stats_lock:
                self.retention_pruned_segments += removed
                self.retention_pruned_bytes += removed_bytes
        return True

    def _retention_plan_locked(
        self,
        *,
        retention_segments: int,
        retention_max_bytes: int,
        retention_max_age_seconds: int,
    ) -> dict[str, Any]:
        """在锁内计算只读保留计划；不写清单、不删除归档段。"""
        assert self.path is not None
        assert self.retention_manifest_path is not None
        own_policy_enabled = bool(
            retention_segments > 0
            or retention_max_bytes > 0
            or retention_max_age_seconds > 0
        )
        result: dict[str, Any] = {
            "available": False,
            "reason": "unknown",
            "manifest_exists": False,
            "manifest_valid": None,
            "manifest_reason": "not checked",
            "manifest_update_required": False,
            "manifest_changed_fields": [],
            "disk_segments": [],
            "active_segments": [],
            "keep_segments": [],
            "prune_segments": [],
            "retained_bytes": 0,
            "prune_bytes": 0,
            "current_retained_bytes": None,
            "retained_from_seq": None,
            "retained_from_prev_hash": None,
            "over_budget": False,
            "over_age": False,
        }
        manifest_exists = self.retention_manifest_path.exists()
        result["manifest_exists"] = manifest_exists
        existing_names: list[str] = []
        info: dict[str, Any] | None = None
        if manifest_exists:
            info = self._load_retention_manifest_info_locked()
            result["manifest_valid"] = info.get("valid")
            result["manifest_reason"] = info.get("reason")
            result["current_retained_bytes"] = info.get("retained_bytes")
            if info.get("valid") is not True:
                result["reason"] = (
                    f"retention manifest invalid: {info.get('reason') or 'unknown error'}"
                )
                return result
            existing_names = list(info.get("active_segments") or [])
            result["active_segments"] = existing_names
            for name in existing_names:
                if not self.path.with_name(name).exists():
                    result["reason"] = f"retention manifest active segment missing: {name}"
                    return result
        else:
            result["manifest_valid"] = True if own_policy_enabled else None
            result["manifest_reason"] = "not created yet" if own_policy_enabled else "disabled"
        segment_paths = self._segment_paths()
        result["disk_segments"] = [path.name for path in segment_paths]
        if not segment_paths:
            if manifest_exists and existing_names:
                result["reason"] = "retention manifest active segments are missing on disk"
                return result
            result["available"] = True
            result["reason"] = "ok"
            return result
        keep_paths = self._select_retention_paths(
            segment_paths,
            retention_segments=retention_segments,
            retention_max_bytes=retention_max_bytes,
            retention_max_age_seconds=retention_max_age_seconds,
        )
        if not keep_paths:
            result["reason"] = "no retention segments selected"
            return result
        keep_names = {path.name for path in keep_paths}
        prune_paths = [path for path in segment_paths if path.name not in keep_names]
        keep_bytes = 0
        for path in keep_paths:
            try:
                keep_bytes += path.stat().st_size
            except OSError as exc:
                raise OSError(f"audit retention segment stat failed: {exc}") from exc
        prune_bytes = 0
        for path in prune_paths:
            try:
                prune_bytes += path.stat().st_size
            except OSError as exc:
                raise OSError(f"audit retention segment stat failed: {exc}") from exc
        first_entry = self._first_chained_entry(keep_paths[0])
        baseline_seq = int(first_entry["seq"])
        baseline_prev_hash = str(first_entry["prev_hash"])
        over_age = False
        if retention_max_age_seconds > 0:
            try:
                newest_mtime = segment_paths[-1].stat().st_mtime
            except OSError as exc:
                raise OSError(f"audit retention segment stat failed: {exc}") from exc
            over_age = (time.time() - newest_mtime) > retention_max_age_seconds
        over_budget = bool(
            retention_max_bytes > 0 and keep_bytes > retention_max_bytes
        )
        changed_fields: list[str] = []
        keep_name_list = [path.name for path in keep_paths]
        if manifest_exists:
            if prune_paths:
                changed_fields.append("prune_segments")
            if info is not None:
                if info.get("active_segments") != keep_name_list:
                    changed_fields.append("active_segments")
                if info.get("manifest_policy_segments") != retention_segments:
                    changed_fields.append("policy_segments")
                if info.get("manifest_policy_max_bytes") != retention_max_bytes:
                    changed_fields.append("policy_max_bytes")
                if info.get("retained_bytes") != keep_bytes:
                    changed_fields.append("retained_bytes")
                if info.get("manifest_policy_max_age_seconds") != retention_max_age_seconds:
                    changed_fields.append("policy_max_age_seconds")
                if info.get("retained_from_seq") != baseline_seq:
                    changed_fields.append("retained_from_seq")
                if info.get("retained_from_prev_hash") != baseline_prev_hash:
                    changed_fields.append("retained_from_prev_hash")
        elif own_policy_enabled:
            changed_fields.append("manifest_created")
        result.update(
            {
                "available": True,
                "reason": "ok",
                "manifest_update_required": bool(changed_fields),
                "manifest_changed_fields": changed_fields,
                "keep_segments": keep_name_list,
                "prune_segments": [path.name for path in prune_paths],
                "retained_bytes": keep_bytes,
                "prune_bytes": prune_bytes,
                "retained_from_seq": baseline_seq,
                "retained_from_prev_hash": baseline_prev_hash,
                "over_budget": over_budget,
                "over_age": over_age,
            }
        )
        return result

    def retention_plan(
        self,
        *,
        segments: int | None = None,
        max_bytes: int | None = None,
        max_age_seconds: int | None = None,
    ) -> dict[str, Any]:
        """只读预览当前或候选保留策略将保留/清理哪些归档段及是否改写清单。"""

        def _resolve(label: str, override: int | None, current: int) -> int:
            if override is None:
                return current
            if isinstance(override, bool) or not isinstance(override, int) or override < 0:
                raise ValueError(f"{label} must be a non-negative integer")
            return override

        effective_segments = _resolve("segments", segments, self.retention_segments)
        effective_max_bytes = _resolve("max_bytes", max_bytes, self.retention_max_bytes)
        effective_max_age_seconds = _resolve(
            "max_age_seconds", max_age_seconds, self.retention_max_age_seconds
        )
        if effective_max_bytes > 0 and self.max_bytes <= 0:
            raise ValueError("AUDIT_RETENTION_MAX_BYTES requires AUDIT_MAX_BYTES > 0")
        if effective_max_bytes > 0 and effective_max_bytes < self.max_bytes:
            raise ValueError(
                "AUDIT_RETENTION_MAX_BYTES must be at least AUDIT_MAX_BYTES"
            )
        if effective_max_age_seconds > 0 and self.max_bytes <= 0:
            raise ValueError(
                "AUDIT_RETENTION_MAX_AGE_SECONDS requires AUDIT_MAX_BYTES > 0"
            )
        current_policy = {
            "segments": self.retention_segments,
            "max_bytes": self.retention_max_bytes,
            "max_age_seconds": self.retention_max_age_seconds,
            "enabled": self._retention_policy_enabled(),
        }
        effective_policy = {
            "segments": effective_segments,
            "max_bytes": effective_max_bytes,
            "max_age_seconds": effective_max_age_seconds,
            "enabled": bool(
                effective_segments > 0
                or effective_max_bytes > 0
                or effective_max_age_seconds > 0
            ),
        }
        overrides: dict[str, int] = {}
        if segments is not None:
            overrides["segments"] = effective_segments
        if max_bytes is not None:
            overrides["max_bytes"] = effective_max_bytes
        if max_age_seconds is not None:
            overrides["max_age_seconds"] = effective_max_age_seconds
        planned: dict[str, Any] = {
            "available": False,
            "reason": "audit path not configured",
            "manifest_exists": False,
            "manifest_valid": None,
            "manifest_reason": "audit path not configured",
            "manifest_update_required": False,
            "manifest_changed_fields": [],
            "disk_segments": [],
            "active_segments": [],
            "keep_segments": [],
            "prune_segments": [],
            "retained_bytes": 0,
            "prune_bytes": 0,
            "current_retained_bytes": None,
            "retained_from_seq": None,
            "retained_from_prev_hash": None,
            "over_budget": False,
            "over_age": False,
        }
        if self.path is None or self.retention_manifest_path is None or self._lock_path is None:
            pass
        elif self.retention_error and "conflicts with" in self.retention_error:
            planned["reason"] = self.retention_error
        else:
            try:
                with self._lock:
                    with _interprocess_lock(self._lock_path):
                        planned = self._retention_plan_locked(
                            retention_segments=effective_segments,
                            retention_max_bytes=effective_max_bytes,
                            retention_max_age_seconds=effective_max_age_seconds,
                        )
            except (OSError, ValueError) as exc:
                planned = {
                    **planned,
                    "available": False,
                    "reason": str(exc),
                }
        return {
            "generated_at": utc_now(),
            "available": planned["available"],
            "reason": planned["reason"],
            "current_policy": current_policy,
            "policy": effective_policy,
            "overrides": overrides,
            "audit_max_bytes": self.max_bytes,
            "manifest_exists": planned["manifest_exists"],
            "manifest_valid": planned["manifest_valid"],
            "manifest_reason": planned["manifest_reason"],
            "manifest_update_required": planned["manifest_update_required"],
            "manifest_changed_fields": planned["manifest_changed_fields"],
            "disk_segments": planned["disk_segments"],
            "active_segments": planned["active_segments"],
            "keep_segments": planned["keep_segments"],
            "prune_segments": planned["prune_segments"],
            "retained_bytes": planned["retained_bytes"],
            "prune_bytes": planned["prune_bytes"],
            "current_retained_bytes": planned["current_retained_bytes"],
            "retained_from_seq": planned["retained_from_seq"],
            "retained_from_prev_hash": planned["retained_from_prev_hash"],
            "over_budget": planned["over_budget"],
            "over_age": planned["over_age"],
        }

    def reconcile_retention(self) -> dict[str, Any]:
        """按当前配置执行一次运行时保留对账，并返回对账前后的保留计划。

        仅使用当前进程配置的保留策略，不接受候选覆盖参数；对账过程在审计文件锁内
        串行执行并复用轮转/启动期相同的清单写入与归档段裁剪逻辑。失败时记录
        ``manual_retention_*`` 状态并抛出 ``AuditRetentionError``（失败关闭）。
        """
        current_policy = {
            "segments": self.retention_segments,
            "max_bytes": self.retention_max_bytes,
            "max_age_seconds": self.retention_max_age_seconds,
            "enabled": self._retention_policy_enabled(),
        }
        if self.path is None or self.retention_manifest_path is None or self._lock_path is None:
            return {
                "checked_at": utc_now(),
                "available": False,
                "reason": "audit path not configured",
                "current_policy": current_policy,
                "changed": False,
                "manifest_updated": False,
                "pruned_segments": 0,
                "pruned_bytes": 0,
                "pruned_segment_names": [],
                "before_plan": None,
                "after_plan": None,
            }

        def _manifest_signature() -> tuple[int, int, int] | None:
            path = self.retention_manifest_path
            if path is None:
                return None
            try:
                st = path.stat()
            except OSError:
                return None
            return (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))

        with self._stats_lock:
            before_segments = self.retention_pruned_segments
            before_bytes = self.retention_pruned_bytes
        manifest_before = _manifest_signature()

        def _record_failure(message: str) -> None:
            manifest_updated = _manifest_signature() != manifest_before
            with self._stats_lock:
                pruned_segments = self.retention_pruned_segments - before_segments
                pruned_bytes = self.retention_pruned_bytes - before_bytes
                self.manual_retention_checked = True
                self.manual_retention_checked_at = utc_now()
                self.manual_retention_pruned_segments = pruned_segments
                self.manual_retention_pruned_bytes = pruned_bytes
                self.manual_retention_manifest_updated = manifest_updated
                self.manual_retention_error = message

        if self.retention_error:
            message = self.retention_error
            _record_failure(message)
            logger.error("audit manual retention reconcile failed: %s", message)
            raise AuditRetentionError(message)
        if not self.enabled:
            message = "audit log not enabled"
            _record_failure(message)
            logger.error("audit manual retention reconcile failed: %s", message)
            raise AuditRetentionError(message)

        try:
            with self._crypto_lock:
                with self._lock:
                    with _interprocess_lock(self._lock_path):
                        before_plan = self._retention_plan_locked(
                            retention_segments=self.retention_segments,
                            retention_max_bytes=self.retention_max_bytes,
                            retention_max_age_seconds=self.retention_max_age_seconds,
                        )
                        if before_plan.get("available") is not True:
                            raise AuditRetentionError(
                                str(before_plan.get("reason") or "retention plan unavailable")
                            )
                        manifest_updated = self._reconcile_retention_locked()
                        after_plan = self._retention_plan_locked(
                            retention_segments=self.retention_segments,
                            retention_max_bytes=self.retention_max_bytes,
                            retention_max_age_seconds=self.retention_max_age_seconds,
                        )
        except Exception as exc:
            message = str(exc)
            _record_failure(message)
            logger.error("audit manual retention reconcile failed: %s", message)
            if isinstance(exc, AuditRetentionError):
                raise
            raise AuditRetentionError(message) from exc

        checked_at = utc_now()
        with self._stats_lock:
            pruned_segments = self.retention_pruned_segments - before_segments
            pruned_bytes = self.retention_pruned_bytes - before_bytes
            self.manual_retention_checked = True
            self.manual_retention_checked_at = checked_at
            self.manual_retention_pruned_segments = pruned_segments
            self.manual_retention_pruned_bytes = pruned_bytes
            self.manual_retention_manifest_updated = manifest_updated
            self.manual_retention_error = None
        changed = bool(manifest_updated or pruned_segments > 0 or pruned_bytes > 0)
        result = {
            "checked_at": checked_at,
            "available": True,
            "reason": "ok",
            "current_policy": current_policy,
            "changed": changed,
            "manifest_updated": manifest_updated,
            "pruned_segments": pruned_segments,
            "pruned_bytes": pruned_bytes,
            "pruned_segment_names": list(before_plan.get("prune_segments") or []),
            "before_plan": before_plan,
            "after_plan": after_plan,
        }
        logger.info(
            "audit manual retention reconciled: changed=%s manifest_updated=%s "
            "pruned_segments=%d pruned_bytes=%d",
            changed,
            manifest_updated,
            pruned_segments,
            pruned_bytes,
        )
        return result

    def _append_auto_retention_history_locked(
        self,
        *,
        run: int,
        started_at: str,
        finished_at: str,
        duration_seconds: float,
        outcome: str,
        changed: bool,
        pruned_segments: int,
        pruned_bytes: int,
        manifest_updated: bool,
        lock_wait_seconds: float | None,
        lock_timed_out: bool,
        consecutive_failures: int,
        error: str | None,
    ) -> None:
        """在持有 ``_stats_lock`` 时追加一条有界自动对账运行历史。"""
        if self.auto_retention_history_size <= 0:
            return
        self._auto_retention_history.append(
            {
                "run": run,
                "started_at": started_at,
                "finished_at": finished_at,
                "duration_seconds": round(max(0.0, float(duration_seconds)), 6),
                "outcome": outcome,
                "changed": bool(changed),
                "pruned_segments": int(pruned_segments),
                "pruned_bytes": int(pruned_bytes),
                "manifest_updated": bool(manifest_updated),
                "lock_wait_seconds": (
                    None
                    if lock_wait_seconds is None
                    else round(max(0.0, float(lock_wait_seconds)), 6)
                ),
                "lock_timed_out": bool(lock_timed_out),
                "consecutive_failures": int(consecutive_failures),
                "error": error,
            }
        )

    def auto_reconcile_retention(self) -> dict[str, Any]:
        """按当前配置执行一次周期自动保留对账，并记录 ``auto_retention_*`` 状态。

        与手动对账共用同一套锁、清单写入和裁剪逻辑，但不改写 ``manual_retention_*``
        统计；失败时记录 ``auto_retention_error``、累加连续失败计数并抛出
        ``AuditRetentionError``，下一次成功自动恢复健康。
        """
        current_policy = {
            "segments": self.retention_segments,
            "max_bytes": self.retention_max_bytes,
            "max_age_seconds": self.retention_max_age_seconds,
            "enabled": self._retention_policy_enabled(),
        }
        attempt_started_at = utc_now()
        attempt_started_mono = time.monotonic()
        if self.path is None or self.retention_manifest_path is None or self._lock_path is None:
            return {
                "checked_at": utc_now(),
                "available": False,
                "reason": "audit path not configured",
                "current_policy": current_policy,
                "changed": False,
                "manifest_updated": False,
                "pruned_segments": 0,
                "pruned_bytes": 0,
                "pruned_segment_names": [],
                "before_plan": None,
                "after_plan": None,
                "lock_wait_seconds": None,
            }

        def _manifest_signature() -> tuple[int, int, int] | None:
            path = self.retention_manifest_path
            if path is None:
                return None
            try:
                st = path.stat()
            except OSError:
                return None
            return (st.st_mtime_ns, st.st_size, getattr(st, "st_ino", 0))

        with self._stats_lock:
            before_segments = self.retention_pruned_segments
            before_bytes = self.retention_pruned_bytes
        manifest_before = _manifest_signature()

        def _record_failure(
            message: str,
            *,
            lock_timed_out: bool = False,
            lock_wait_seconds: float | None = None,
            lock_stage_waits: dict[str, float | None] | None = None,
        ) -> None:
            manifest_updated = _manifest_signature() != manifest_before
            finished_at = utc_now()
            duration_seconds = round(
                max(0.0, time.monotonic() - attempt_started_mono), 6
            )
            with self._stats_lock:
                pruned_segments = self.retention_pruned_segments - before_segments
                pruned_bytes = self.retention_pruned_bytes - before_bytes
                self.auto_retention_runs += 1
                self.auto_retention_failures += 1
                self.auto_retention_consecutive_failures += 1
                self.auto_retention_checked = True
                self.auto_retention_checked_at = finished_at
                changed = bool(
                    manifest_updated or pruned_segments > 0 or pruned_bytes > 0
                )
                self.auto_retention_changed = changed
                self.auto_retention_pruned_segments = pruned_segments
                self.auto_retention_pruned_bytes = pruned_bytes
                self.auto_retention_manifest_updated = manifest_updated
                if manifest_updated:
                    self.auto_retention_manifest_updates += 1
                if lock_timed_out:
                    self.auto_retention_lock_timeouts += 1
                if lock_wait_seconds is not None:
                    self.auto_retention_last_lock_wait_seconds = round(
                        max(0.0, float(lock_wait_seconds)), 6
                    )
                if lock_stage_waits is not None:
                    self.auto_retention_last_crypto_lock_wait_seconds = lock_stage_waits.get(
                        "crypto"
                    )
                    self.auto_retention_last_instance_lock_wait_seconds = lock_stage_waits.get(
                        "instance"
                    )
                    self.auto_retention_last_file_lock_wait_seconds = lock_stage_waits.get(
                        "file"
                    )
                self.auto_retention_error = message
                self.auto_retention_last_failure_at = finished_at
                self.auto_retention_last_failure_error = message
                self._append_auto_retention_history_locked(
                    run=self.auto_retention_runs,
                    started_at=attempt_started_at,
                    finished_at=finished_at,
                    duration_seconds=duration_seconds,
                    outcome="failure",
                    changed=changed,
                    pruned_segments=pruned_segments,
                    pruned_bytes=pruned_bytes,
                    manifest_updated=manifest_updated,
                    lock_wait_seconds=lock_wait_seconds,
                    lock_timed_out=lock_timed_out,
                    consecutive_failures=self.auto_retention_consecutive_failures,
                    error=message,
                )

        if self.retention_error:
            message = self.retention_error
            _record_failure(message)
            logger.error("audit auto retention reconcile failed: %s", message)
            raise AuditRetentionError(message)
        if not self.enabled:
            message = "audit log not enabled"
            _record_failure(message)
            logger.error("audit auto retention reconcile failed: %s", message)
            raise AuditRetentionError(message)

        lock_timeout_value = float(self.auto_retention_lock_timeout_seconds)
        lock_timeout = (
            lock_timeout_value
            if self.auto_retention_lock_timeout_seconds > 0
            else None
        )
        lock_wait_started = time.monotonic()
        deadline = (
            None if lock_timeout is None else lock_wait_started + lock_timeout
        )
        lock_wait_seconds: float | None = None
        lock_stage_waits: dict[str, float | None] = {
            "crypto": None,
            "instance": None,
            "file": None,
        }
        try:
            with _lock_before_deadline(
                self._crypto_lock,
                deadline=deadline,
                timeout_value=lock_timeout_value,
                wait_record=lock_stage_waits,
                stage="crypto",
            ):
                with _lock_before_deadline(
                    self._lock,
                    deadline=deadline,
                    timeout_value=lock_timeout_value,
                    wait_record=lock_stage_waits,
                    stage="instance",
                ):
                    file_started = time.monotonic()
                    file_timeout = (
                        None
                        if deadline is None
                        else max(0.0, deadline - time.monotonic())
                    )
                    try:
                        with _interprocess_lock(
                            self._lock_path,
                            timeout_seconds=file_timeout,
                            timeout_error_label=lock_timeout_value,
                        ):
                            lock_stage_waits["file"] = round(
                                max(0.0, time.monotonic() - file_started), 6
                            )
                            lock_wait_seconds = round(
                                max(0.0, time.monotonic() - lock_wait_started), 6
                            )
                            before_plan = self._retention_plan_locked(
                                retention_segments=self.retention_segments,
                                retention_max_bytes=self.retention_max_bytes,
                                retention_max_age_seconds=self.retention_max_age_seconds,
                            )
                            if before_plan.get("available") is not True:
                                raise AuditRetentionError(
                                    str(before_plan.get("reason") or "retention plan unavailable")
                                )
                            manifest_updated = self._reconcile_retention_locked()
                            after_plan = self._retention_plan_locked(
                                retention_segments=self.retention_segments,
                                retention_max_bytes=self.retention_max_bytes,
                                retention_max_age_seconds=self.retention_max_age_seconds,
                            )
                    finally:
                        if lock_stage_waits["file"] is None:
                            lock_stage_waits["file"] = round(
                                max(0.0, time.monotonic() - file_started), 6
                            )
        except Exception as exc:
            message = str(exc)
            if lock_wait_seconds is None:
                lock_wait_seconds = round(
                    max(0.0, time.monotonic() - lock_wait_started), 6
                )
            _record_failure(
                message,
                lock_timed_out=isinstance(exc, AuditLockTimeoutError),
                lock_wait_seconds=lock_wait_seconds,
                lock_stage_waits=lock_stage_waits,
            )
            logger.error("audit auto retention reconcile failed: %s", message)
            if isinstance(exc, AuditRetentionError):
                raise
            raise AuditRetentionError(message) from exc

        checked_at = utc_now()
        duration_seconds = round(
            max(0.0, time.monotonic() - attempt_started_mono), 6
        )
        with self._stats_lock:
            pruned_segments = self.retention_pruned_segments - before_segments
            pruned_bytes = self.retention_pruned_bytes - before_bytes
            previous_consecutive_failures = self.auto_retention_consecutive_failures
            self.auto_retention_runs += 1
            self.auto_retention_consecutive_failures = 0
            if previous_consecutive_failures > 0:
                self.auto_retention_recoveries += 1
            self.auto_retention_checked = True
            self.auto_retention_checked_at = checked_at
            self.auto_retention_succeeded_at = checked_at
            changed = bool(manifest_updated or pruned_segments > 0 or pruned_bytes > 0)
            self.auto_retention_changed = changed
            self.auto_retention_pruned_segments = pruned_segments
            self.auto_retention_pruned_bytes = pruned_bytes
            self.auto_retention_manifest_updated = manifest_updated
            if manifest_updated:
                self.auto_retention_manifest_updates += 1
            self.auto_retention_last_lock_wait_seconds = lock_wait_seconds
            self.auto_retention_last_crypto_lock_wait_seconds = lock_stage_waits["crypto"]
            self.auto_retention_last_instance_lock_wait_seconds = lock_stage_waits[
                "instance"
            ]
            self.auto_retention_last_file_lock_wait_seconds = lock_stage_waits["file"]
            self.auto_retention_error = None
            self._append_auto_retention_history_locked(
                run=self.auto_retention_runs,
                started_at=attempt_started_at,
                finished_at=checked_at,
                duration_seconds=duration_seconds,
                outcome="success",
                changed=changed,
                pruned_segments=pruned_segments,
                pruned_bytes=pruned_bytes,
                manifest_updated=manifest_updated,
                lock_wait_seconds=lock_wait_seconds,
                lock_timed_out=False,
                consecutive_failures=0,
                error=None,
            )
        result = {
            "checked_at": checked_at,
            "available": True,
            "reason": "ok",
            "current_policy": current_policy,
            "changed": changed,
            "manifest_updated": manifest_updated,
            "pruned_segments": pruned_segments,
            "pruned_bytes": pruned_bytes,
            "pruned_segment_names": list(before_plan.get("prune_segments") or []),
            "before_plan": before_plan,
            "after_plan": after_plan,
            "lock_wait_seconds": lock_wait_seconds,
        }
        logger.info(
            "audit auto retention reconciled: changed=%s manifest_updated=%s "
            "pruned_segments=%d pruned_bytes=%d",
            changed,
            manifest_updated,
            pruned_segments,
            pruned_bytes,
        )
        return result

    def _compute_auto_retention_delay(self) -> tuple[float, float, bool]:
        """计算下一次自动对账等待时长（基础间隔 + 失败指数退避 + 随机抖动）。"""
        interval = float(self.auto_retention_interval_seconds)
        if interval <= 0:
            return 0.0, 0.0, False
        with self._stats_lock:
            consecutive_failures = self.auto_retention_consecutive_failures
        backoff_active = bool(
            consecutive_failures > 0 and self.auto_retention_backoff_max_seconds > 0
        )
        base_delay = interval
        if backoff_active:
            cap = max(interval, float(self.auto_retention_backoff_max_seconds))
            exponent = min(consecutive_failures, 30)
            base_delay = min(interval * float(2**exponent), cap)
        jitter_seconds = 0.0
        if self.auto_retention_jitter_seconds > 0:
            jitter_seconds = random.uniform(0.0, float(self.auto_retention_jitter_seconds))
        return base_delay + jitter_seconds, jitter_seconds, backoff_active

    def _schedule_auto_retention_next_run(
        self,
        delay: float,
        *,
        jitter_seconds: float = 0.0,
        backoff_active: bool = False,
    ) -> None:
        """记录下一周期截止时间与调度等待明细（单调时钟用于看门狗）。"""
        safe_delay = max(0.0, float(delay))
        next_monotonic = time.monotonic() + safe_delay
        next_at = _utc_from_epoch(time.time() + safe_delay)
        with self._stats_lock:
            self._auto_retention_next_run_monotonic = next_monotonic
            self._auto_retention_next_run_at = next_at
            self._auto_retention_next_delay_seconds = round(safe_delay, 6)
            self.auto_retention_last_jitter_seconds = round(
                max(0.0, float(jitter_seconds)), 6
            )
            self._auto_retention_backoff_active = bool(backoff_active)

    def _clear_auto_retention_next_run(self) -> None:
        with self._stats_lock:
            self._auto_retention_next_run_monotonic = None
            self._auto_retention_next_run_at = None
            self._auto_retention_next_delay_seconds = None
            self._auto_retention_backoff_active = False

    def _record_auto_retention_control_sync_error(self, message: str) -> None:
        with self._stats_lock:
            self.auto_retention_control_sync_errors += 1
            self.auto_retention_control_last_sync_error = message
        logger.error("audit auto retention control sync failed: %s", message)

    def _auto_retention_control_signature_required(self) -> bool:
        """配置 Ed25519 签名、信任公钥或吊销校验时，共享控制状态必须带签名。"""
        return bool(
            self.signing_requested
            or self.trusted_public_keys
            or self.signing_error is not None
            or self.trust_store_error is not None
            or self.revocation_list_path is not None
        )

    def _sign_auto_retention_control_state_locked(
        self,
        state: dict[str, Any],
        *,
        label: str = "automatic retention control state",
    ) -> dict[str, Any]:
        """按当前审计签名配置为共享控制状态或锚链条目附加 Ed25519 签名。"""
        signed = {
            key: value
            for key, value in state.items()
            if key not in _CONTROL_SIGNATURE_FIELDS
        }
        if not self._auto_retention_control_signature_required():
            return signed
        if (
            self.signing_key is None
            or self.signing_key_id is None
            or self.public_key_b64 is None
        ):
            raise AuditRetentionError(f"{label} signing key unavailable")
        signed["signature_algorithm"] = "ed25519"
        signed["key_id"] = self.signing_key_id
        signed["public_key"] = self.public_key_b64
        signed["signature"] = _compute_ed25519_signature(signed, self.signing_key)
        return signed

    def _verify_auto_retention_control_state_signature_locked(
        self,
        state: dict[str, Any],
        *,
        label: str = "automatic retention control state",
    ) -> dict[str, Any]:
        """校验共享控制状态或锚链条目签名，覆盖当前密钥、轮换信任公钥与吊销名单。"""
        signature_algorithm = state.get("signature_algorithm")
        key_id = state.get("key_id")
        public_key = state.get("public_key")
        signature = state.get("signature")
        required = self._auto_retention_control_signature_required()
        if not required:
            if any(
                value is not None
                for value in (signature_algorithm, key_id, public_key, signature)
            ):
                raise AuditRetentionError(
                    f"{label} invalid: signature verification unavailable"
                )
            return {}
        if signature_algorithm is None:
            raise AuditRetentionError(
                f"{label} invalid: signature missing"
            )
        if signature_algorithm != "ed25519":
            raise AuditRetentionError(
                f"{label} invalid: signature algorithm mismatch"
            )
        if (
            not isinstance(key_id, str)
            or not key_id.strip()
            or not isinstance(public_key, str)
            or not public_key.strip()
            or not isinstance(signature, str)
            or not signature.strip()
        ):
            raise AuditRetentionError(
                f"{label} invalid: malformed signature fields"
            )
        if key_id in self.revoked_key_ids:
            raise AuditRetentionError(
                f"{label} invalid: signing key revoked"
            )
        verify_key: Ed25519PublicKey | None = None
        expected_public_b64: str | None = None
        if self.signing_key is not None and key_id == self.signing_key_id:
            verify_key = self.signing_key.public_key()
            expected_public_b64 = self.public_key_b64
        elif key_id in self.trusted_public_keys:
            trusted_raw, trusted_b64 = self.trusted_public_keys[key_id]
            verify_key = Ed25519PublicKey.from_public_bytes(trusted_raw)
            expected_public_b64 = trusted_b64
        else:
            raise AuditRetentionError(
                f"{label} invalid: signing key mismatch"
            )
        if expected_public_b64 is not None and public_key != expected_public_b64:
            raise AuditRetentionError(
                f"{label} invalid: public key mismatch"
            )
        if not _verify_ed25519_signature(state, signature, verify_key):
            raise AuditRetentionError(
                f"{label} invalid: signature invalid"
            )
        return {
            "signature_algorithm": "ed25519",
            "key_id": key_id,
            "public_key": public_key,
            "signature": signature,
        }

    def _auto_retention_control_source_sig_locked(
        self,
    ) -> tuple[Any, Any, Any, Any]:
        """状态、锚链、外部见证与只读钉住文件 stat 指纹；任一变化都会触发重新校验。"""
        state_sig: tuple[int, int, int] | None = None
        if self.auto_retention_control_path is not None:
            try:
                st = self.auto_retention_control_path.stat()
                state_sig = (
                    st.st_mtime_ns,
                    st.st_size,
                    getattr(st, "st_ino", 0),
                )
            except OSError:
                state_sig = None
        anchor_sig: tuple[int, int, int] | None = None
        if self.auto_retention_control_anchor_path is not None:
            try:
                st = self.auto_retention_control_anchor_path.stat()
                anchor_sig = (
                    st.st_mtime_ns,
                    st.st_size,
                    getattr(st, "st_ino", 0),
                )
            except OSError:
                anchor_sig = None
        witness_sig: tuple[int, int, int] | None = None
        if self.auto_retention_control_witness_path is not None:
            try:
                st = self.auto_retention_control_witness_path.stat()
                witness_sig = (
                    st.st_mtime_ns,
                    st.st_size,
                    getattr(st, "st_ino", 0),
                )
            except OSError:
                witness_sig = None
        pin_sig: tuple[int, int, int] | None = None
        if self.auto_retention_control_witness_pin_path is not None:
            try:
                st = self.auto_retention_control_witness_pin_path.stat()
                pin_sig = (
                    st.st_mtime_ns,
                    st.st_size,
                    getattr(st, "st_ino", 0),
                )
            except OSError:
                pin_sig = None
        return state_sig, anchor_sig, witness_sig, pin_sig

    def _set_auto_retention_control_anchor_stats(
        self, info: dict[str, Any] | None
    ) -> None:
        with self._stats_lock:
            if info is None:
                self._auto_retention_control_anchor_sequence = 0
                self._auto_retention_control_anchor_hash = None
                self._auto_retention_control_anchor_entries = 0
            else:
                self._auto_retention_control_anchor_sequence = int(info["sequence"])
                self._auto_retention_control_anchor_hash = str(info["entry_hash"])
                self._auto_retention_control_anchor_entries = int(info["history_seq"])

    def _load_auto_retention_control_anchor_locked(self) -> dict[str, Any] | None:
        """读取并校验共享控制状态追加式单调锚链；不存在返回 None。"""
        if self.auto_retention_control_witness_error:
            raise AuditRetentionError(
                "automatic retention control state witness invalid: "
                + self.auto_retention_control_witness_error
            )
        if self.auto_retention_control_witness_pin_error:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                + self.auto_retention_control_witness_pin_error
            )
        path = self.auto_retention_control_anchor_path
        if path is None:
            return None
        if self.auto_retention_control_anchor_error:
            raise AuditRetentionError(
                "automatic retention control state anchor invalid: "
                + self.auto_retention_control_anchor_error
            )
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self._verify_auto_retention_control_witness_locked(None)
            return None
        except OSError as exc:
            raise AuditRetentionError(
                f"automatic retention control state anchor read failed: {exc}"
            ) from exc
        lines = raw.splitlines()
        if not lines or any(not line.strip() for line in lines):
            raise AuditRetentionError(
                "automatic retention control state anchor invalid: empty or malformed anchor history"
            )
        label = "automatic retention control state anchor"
        expected_prev_hash = GENESIS_HASH
        previous_sequence = 0
        last_info: dict[str, Any] | None = None
        entries: list[dict[str, Any]] = []
        for index, line in enumerate(lines, start=1):
            try:
                parsed = json.loads(line)
            except (ValueError, TypeError) as exc:
                raise AuditRetentionError(
                    f"{label} invalid: malformed JSON at line {index}"
                ) from exc
            if not isinstance(parsed, dict):
                raise AuditRetentionError(
                    f"{label} invalid: line {index} is not a JSON object"
                )
            version = parsed.get("version")
            history_seq = parsed.get("history_seq")
            prev_hash = parsed.get("prev_hash")
            sequence = parsed.get("sequence")
            state_sha256 = parsed.get("state_sha256")
            recorded_at = parsed.get("recorded_at")
            entry_hash = parsed.get("entry_hash")
            if (
                isinstance(version, bool)
                or not isinstance(version, int)
                or version != 1
            ):
                raise AuditRetentionError(
                    f"{label} invalid: unsupported version at line {index}"
                )
            if (
                isinstance(history_seq, bool)
                or not isinstance(history_seq, int)
                or history_seq != index
            ):
                raise AuditRetentionError(
                    f"{label} invalid: malformed history sequence at line {index}"
                )
            if not _is_hex64(prev_hash) or prev_hash != expected_prev_hash:
                raise AuditRetentionError(
                    f"{label} invalid: broken hash chain at line {index}"
                )
            if (
                isinstance(sequence, bool)
                or not isinstance(sequence, int)
                or sequence < 1
                or sequence != previous_sequence + 1
            ):
                raise AuditRetentionError(
                    f"{label} invalid: malformed control sequence at line {index}"
                )
            if not _is_hex64(state_sha256):
                raise AuditRetentionError(
                    f"{label} invalid: malformed state hash at line {index}"
                )
            if not isinstance(recorded_at, str) or not recorded_at.strip():
                raise AuditRetentionError(
                    f"{label} invalid: malformed recorded_at at line {index}"
                )
            if not _is_hex64(entry_hash) or entry_hash != _compute_control_anchor_entry_hash(
                parsed
            ):
                raise AuditRetentionError(
                    f"{label} invalid: entry hash mismatch at line {index}"
                )
            self._verify_auto_retention_control_state_signature_locked(
                parsed, label=label
            )
            expected_prev_hash = entry_hash
            previous_sequence = sequence
            entries.append(parsed)
            last_info = {
                "version": 1,
                "history_seq": history_seq,
                "sequence": sequence,
                "state_sha256": state_sha256,
                "recorded_at": recorded_at,
                "prev_hash": prev_hash,
                "entry_hash": entry_hash,
            }
        self._verify_auto_retention_control_witness_locked(entries)
        return last_info

    def _set_auto_retention_control_witness_stats(
        self, entries: list[dict[str, Any]] | None, *, count: int | None = None
    ) -> None:
        with self._stats_lock:
            if not entries:
                self._auto_retention_control_witness_sequence = 0
                self._auto_retention_control_witness_hash = None
                self._auto_retention_control_witness_entries = 0
            else:
                last = entries[-1]
                self._auto_retention_control_witness_sequence = int(last["sequence"])
                self._auto_retention_control_witness_hash = str(last["entry_hash"])
                self._auto_retention_control_witness_entries = (
                    len(entries) if count is None else int(count)
                )

    def _verify_auto_retention_control_witness_locked(
        self, anchor_entries: list[dict[str, Any]] | None
    ) -> None:
        """校验外部见证文件是锚链的完整前缀；见证超前于锚链即检出整链回滚。"""
        witness_path = self.auto_retention_control_witness_path
        if witness_path is None:
            return
        try:
            raw = witness_path.read_text(encoding="utf-8")
        except FileNotFoundError:
            if anchor_entries:
                raise AuditRetentionError(
                    "automatic retention control state witness invalid: witness missing"
                )
            self._set_auto_retention_control_witness_stats(None)
            self._verify_auto_retention_control_witness_pin_locked([])
            return
        except OSError as exc:
            raise AuditRetentionError(
                f"automatic retention control state witness read failed: {exc}"
            ) from exc
        lines = raw.splitlines()
        if not lines or any(not line.strip() for line in lines):
            raise AuditRetentionError(
                "automatic retention control state witness invalid: "
                "empty or malformed witness history"
            )
        witness_entries: list[dict[str, Any]] = []
        for index, line in enumerate(lines, start=1):
            try:
                parsed = json.loads(line)
            except (ValueError, TypeError) as exc:
                raise AuditRetentionError(
                    "automatic retention control state witness invalid: "
                    f"malformed JSON at line {index}"
                ) from exc
            if not isinstance(parsed, dict):
                raise AuditRetentionError(
                    "automatic retention control state witness invalid: "
                    f"line {index} is not a JSON object"
                )
            witness_entries.append(parsed)
        anchor_list = anchor_entries or []
        if not anchor_list:
            raise AuditRetentionError(
                "automatic retention control state witness invalid: "
                "anchor missing while witness present"
            )
        if len(witness_entries) > len(anchor_list):
            raise AuditRetentionError(
                "automatic retention control state witness invalid: "
                f"anchor chain ({len(anchor_list)} entries) shorter than witness "
                f"({len(witness_entries)} entries)"
            )
        for index, (witness_entry, anchor_entry) in enumerate(
            zip(witness_entries, anchor_list), start=1
        ):
            if witness_entry != anchor_entry:
                raise AuditRetentionError(
                    "automatic retention control state witness mismatch: "
                    f"entry {index} differs from anchor chain"
                )
        self._set_auto_retention_control_witness_stats(witness_entries)
        self._verify_auto_retention_control_witness_pin_locked(anchor_list)

    def _verify_auto_retention_control_witness_pin_locked(
        self, anchor_entries: list[dict[str, Any]]
    ) -> None:
        """校验外部只读钉住检查点；钉住历史条目短于检查点即检出三文件整体回滚。"""
        pin_path = self.auto_retention_control_witness_pin_path
        if pin_path is None:
            return
        try:
            raw = pin_path.read_text(encoding="utf-8")
        except FileNotFoundError as exc:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: pin missing"
            ) from exc
        except OSError as exc:
            raise AuditRetentionError(
                f"automatic retention control state witness pin read failed: {exc}"
            ) from exc
        try:
            payload = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: malformed JSON"
            ) from exc
        if not isinstance(payload, dict):
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "pin is not a JSON object"
            )
        version = payload.get("version")
        if type(version) is not int or version != 1:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "unsupported version"
            )
        history_seq = payload.get("history_seq")
        if type(history_seq) is not int or history_seq < 1:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "malformed history_seq"
            )
        sequence = payload.get("sequence")
        if type(sequence) is not int or sequence < 1:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "malformed sequence"
            )
        entry_hash = payload.get("entry_hash")
        if not _is_hex64(entry_hash):
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "malformed entry_hash"
            )
        pinned_at = payload.get("pinned_at")
        if not isinstance(pinned_at, str) or not pinned_at.strip():
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "malformed pinned_at"
            )
        if not anchor_entries:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                "anchor chain missing while pin present"
            )
        if len(anchor_entries) < history_seq:
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                f"anchor chain ({len(anchor_entries)} entries) shorter than "
                f"pinned checkpoint ({history_seq} entries)"
            )
        pinned_entry = anchor_entries[history_seq - 1]
        if (
            pinned_entry.get("sequence") != sequence
            or pinned_entry.get("entry_hash") != entry_hash
        ):
            raise AuditRetentionError(
                "automatic retention control state witness pin invalid: "
                f"pinned checkpoint mismatch at entry {history_seq}"
            )
        with self._stats_lock:
            self._auto_retention_control_witness_pin_sequence = sequence
            self._auto_retention_control_witness_pin_hash = entry_hash
            self._auto_retention_control_witness_pin_entries = history_seq

    def _ensure_auto_retention_control_anchor_absent_locked(self) -> None:
        if self.auto_retention_control_anchor_path is None:
            return
        info = self._load_auto_retention_control_anchor_locked()
        if info is not None:
            raise AuditRetentionError(
                "automatic retention control state invalid: "
                "state file missing while anchor present"
            )

    def _verify_auto_retention_control_anchor_matches_state_locked(
        self, state: dict[str, Any]
    ) -> dict[str, Any] | None:
        if self.auto_retention_control_anchor_path is None:
            return None
        info = self._load_auto_retention_control_anchor_locked()
        if info is None:
            raise AuditRetentionError(
                "automatic retention control state anchor invalid: anchor missing"
            )
        state_sequence = int(state["sequence"])
        if state_sequence != int(info["sequence"]):
            raise AuditRetentionError(
                "automatic retention control state anchor mismatch: "
                f"state sequence {state_sequence} != anchor sequence {info['sequence']}"
            )
        if _compute_control_state_sha256(state) != info["state_sha256"]:
            raise AuditRetentionError(
                "automatic retention control state anchor mismatch: "
                "state hash differs from latest anchor"
            )
        self._set_auto_retention_control_anchor_stats(info)
        return info

    def _restore_auto_retention_control_state_file_locked(
        self, path: Path, old_bytes: bytes | None
    ) -> str | None:
        """锚链写入失败时尽力恢复写入前的共享控制状态文件字节。"""
        tmp_path = path.with_name(
            f".{path.name}.restore.{os.getpid()}.{threading.get_ident()}"
        )
        try:
            if old_bytes is None:
                path.unlink(missing_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                with tmp_path.open("wb") as handle:
                    handle.write(old_bytes)
                    handle.flush()
                    os.fsync(handle.fileno())
                os.replace(tmp_path, path)
            _fsync_directory(path.parent)
            return None
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return str(exc)

    def _restore_auto_retention_control_anchor_file_locked(
        self, path: Path, previous_size: int, existed: bool
    ) -> str | None:
        """锚链追加失败时尽力回退本次追加并保持原文件状态。"""
        try:
            if not existed:
                path.unlink(missing_ok=True)
            elif path.exists():
                with path.open("r+b") as handle:
                    handle.truncate(previous_size)
                    handle.flush()
                    os.fsync(handle.fileno())
            _fsync_directory(path.parent)
            return None
        except OSError as exc:
            return str(exc)

    def _read_auto_retention_control_state_locked(self) -> dict[str, Any] | None:
        """读取共享暂停状态文件；不存在返回 None，格式/IO 错误抛 AuditRetentionError。"""
        path = self.auto_retention_control_path
        if path is None:
            return None
        try:
            raw = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            self._ensure_auto_retention_control_anchor_absent_locked()
            return None
        except OSError as exc:
            raise AuditRetentionError(
                f"automatic retention control state read failed: {exc}"
            ) from exc
        try:
            parsed = json.loads(raw)
        except (ValueError, TypeError) as exc:
            raise AuditRetentionError(
                f"automatic retention control state invalid: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise AuditRetentionError(
                "automatic retention control state invalid: not an object"
            )
        version = parsed.get("version")
        sequence = parsed.get("sequence")
        paused = parsed.get("paused")
        paused_at = parsed.get("paused_at")
        last_resumed_at = parsed.get("last_resumed_at")
        updated_at = parsed.get("updated_at")
        if isinstance(version, bool) or not isinstance(version, int) or version != 1:
            raise AuditRetentionError(
                "automatic retention control state invalid: unsupported version"
            )
        if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
            raise AuditRetentionError(
                "automatic retention control state invalid: malformed sequence"
            )
        if not isinstance(paused, bool):
            raise AuditRetentionError(
                "automatic retention control state invalid: malformed paused flag"
            )
        for field_name, value in (
            ("paused_at", paused_at),
            ("last_resumed_at", last_resumed_at),
        ):
            if value is not None and (
                not isinstance(value, str) or not value.strip()
            ):
                raise AuditRetentionError(
                    f"automatic retention control state invalid: malformed {field_name}"
                )
        if not isinstance(updated_at, str) or not updated_at.strip():
            raise AuditRetentionError(
                "automatic retention control state invalid: malformed updated_at"
            )
        if paused and paused_at is None:
            raise AuditRetentionError(
                "automatic retention control state invalid: paused state missing paused_at"
            )
        if not paused and paused_at is not None:
            raise AuditRetentionError(
                "automatic retention control state invalid: active state has paused_at"
            )
        signature_fields = self._verify_auto_retention_control_state_signature_locked(
            parsed
        )
        self._verify_auto_retention_control_anchor_matches_state_locked(parsed)
        normalized = {
            "version": 1,
            "sequence": sequence,
            "paused": paused,
            "paused_at": paused_at,
            "last_resumed_at": last_resumed_at,
            "updated_at": updated_at,
        }
        normalized.update(signature_fields)
        return normalized

    def _write_auto_retention_control_state_locked(
        self, state: dict[str, Any]
    ) -> dict[str, Any]:
        """原子写出共享暂停状态，并在配置时追加单调锚链；失败时回退文件与锚链。"""
        path = self.auto_retention_control_path
        if path is None:
            return dict(state)
        signed_state = self._sign_auto_retention_control_state_locked(state)
        try:
            old_state_bytes = path.read_bytes()
        except FileNotFoundError:
            old_state_bytes = None
        except OSError as exc:
            message = f"automatic retention control state read failed: {exc}"
            self._record_auto_retention_control_sync_error(message)
            raise AuditRetentionError(message) from exc

        anchor_path = self.auto_retention_control_anchor_path
        witness_path = self.auto_retention_control_witness_path
        anchor_entry: dict[str, Any] | None = None
        anchor_entry_hash: str | None = None
        anchor_history_seq = 0
        anchor_prev_size = 0
        anchor_existed = False
        anchor_payload: str | None = None
        witness_old_bytes: bytes | None = None
        witness_missing_lines: list[str] = []
        if anchor_path is not None:
            anchor_info = self._load_auto_retention_control_anchor_locked()
            if witness_path is not None:
                try:
                    witness_old_bytes = witness_path.read_bytes()
                except FileNotFoundError:
                    witness_old_bytes = None
                except OSError as exc:
                    message = (
                        f"automatic retention control state witness read failed: {exc}"
                    )
                    self._record_auto_retention_control_sync_error(message)
                    raise AuditRetentionError(message) from exc
                if anchor_info is not None:
                    try:
                        anchor_lines_before = anchor_path.read_text(
                            encoding="utf-8"
                        ).splitlines()
                    except OSError as exc:
                        message = (
                            "automatic retention control state anchor read failed: "
                            f"{exc}"
                        )
                        self._record_auto_retention_control_sync_error(message)
                        raise AuditRetentionError(message) from exc
                    with self._stats_lock:
                        witness_existing_entries = (
                            self._auto_retention_control_witness_entries
                        )
                    witness_missing_lines = anchor_lines_before[
                        witness_existing_entries:
                    ]
            expected_sequence = (
                int(anchor_info["sequence"]) + 1 if anchor_info is not None else 1
            )
            new_sequence = int(signed_state["sequence"])
            if new_sequence != expected_sequence:
                message = (
                    "automatic retention control state anchor mismatch: "
                    f"next state sequence {new_sequence} != expected anchor sequence "
                    f"{expected_sequence}"
                )
                self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message)
            anchor_history_seq = (
                int(anchor_info["history_seq"]) + 1 if anchor_info is not None else 1
            )
            anchor_prev_hash = (
                str(anchor_info["entry_hash"])
                if anchor_info is not None
                else GENESIS_HASH
            )
            base_entry: dict[str, Any] = {
                "version": 1,
                "history_seq": anchor_history_seq,
                "prev_hash": anchor_prev_hash,
                "sequence": new_sequence,
                "state_sha256": _compute_control_state_sha256(signed_state),
                "recorded_at": utc_now(),
            }
            base_entry["entry_hash"] = _compute_control_anchor_entry_hash(base_entry)
            anchor_entry = self._sign_auto_retention_control_state_locked(
                base_entry, label="automatic retention control state anchor"
            )
            anchor_entry_hash = str(base_entry["entry_hash"])
            anchor_payload = (
                json.dumps(anchor_entry, ensure_ascii=False, separators=(",", ":"))
                + "\n"
            )
            try:
                anchor_prev_size = anchor_path.stat().st_size
                anchor_existed = True
            except FileNotFoundError:
                anchor_prev_size = 0
                anchor_existed = False
            except OSError as exc:
                message = f"automatic retention control state anchor stat failed: {exc}"
                self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message) from exc

        state_payload = (
            json.dumps(signed_state, ensure_ascii=False, separators=(",", ":"))
            + "\n"
        )
        tmp_path = path.with_name(
            f".{path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        state_replaced = False
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(state_payload)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, path)
            state_replaced = True
            try:
                _fsync_directory(path.parent)
            except OSError as exc:
                raise AuditRetentionError(
                    f"automatic retention control state directory fsync failed: {exc}"
                ) from exc
        except (AuditRetentionError, OSError) as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            if isinstance(exc, AuditRetentionError):
                message = str(exc)
                cause: BaseException = exc
            else:
                message = f"automatic retention control state write failed: {exc}"
                cause = exc
            if state_replaced:
                restore_error = self._restore_auto_retention_control_state_file_locked(
                    path, old_state_bytes
                )
                if restore_error:
                    message += f"; control state rollback failed: {restore_error}"
            self._record_auto_retention_control_sync_error(message)
            raise AuditRetentionError(message) from cause

        if anchor_path is not None and anchor_entry is not None:
            assert anchor_payload is not None
            try:
                anchor_path.parent.mkdir(parents=True, exist_ok=True)
                with anchor_path.open("a", encoding="utf-8", newline="\n") as handle:
                    handle.write(anchor_payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    _fsync_directory(anchor_path.parent)
                except OSError as exc:
                    raise OSError(
                        f"control state anchor directory fsync failed: {exc}"
                    ) from exc
            except OSError as exc:
                anchor_restore_error = (
                    self._restore_auto_retention_control_anchor_file_locked(
                        anchor_path, anchor_prev_size, anchor_existed
                    )
                )
                state_restore_error = (
                    self._restore_auto_retention_control_state_file_locked(
                        path, old_state_bytes
                    )
                )
                message = f"automatic retention control state anchor write failed: {exc}"
                if anchor_restore_error:
                    message += f"; anchor rollback failed: {anchor_restore_error}"
                if state_restore_error:
                    message += f"; control state rollback failed: {state_restore_error}"
                self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message) from exc

        if witness_path is not None and anchor_entry is not None:
            assert anchor_payload is not None
            witness_payload = (
                "".join(line + "\n" for line in witness_missing_lines)
                + anchor_payload
            )
            witness_touched = False
            try:
                witness_path.parent.mkdir(parents=True, exist_ok=True)
                with witness_path.open("a", encoding="utf-8", newline="\n") as handle:
                    witness_touched = True
                    handle.write(witness_payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    _fsync_directory(witness_path.parent)
                except OSError as exc:
                    raise OSError(
                        f"control state witness directory fsync failed: {exc}"
                    ) from exc
            except OSError as exc:
                witness_restore_error = (
                    self._restore_auto_retention_control_state_file_locked(
                        witness_path, witness_old_bytes
                    )
                    if witness_touched
                    else None
                )
                anchor_restore_error = (
                    self._restore_auto_retention_control_anchor_file_locked(
                        anchor_path, anchor_prev_size, anchor_existed
                    )
                )
                state_restore_error = (
                    self._restore_auto_retention_control_state_file_locked(
                        path, old_state_bytes
                    )
                )
                message = f"automatic retention control state witness write failed: {exc}"
                if witness_restore_error:
                    message += f"; witness rollback failed: {witness_restore_error}"
                if anchor_restore_error:
                    message += f"; anchor rollback failed: {anchor_restore_error}"
                if state_restore_error:
                    message += f"; control state rollback failed: {state_restore_error}"
                self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message) from exc

        self._auto_retention_control_seen = True
        self._auto_retention_control_missing_reported = False
        self._auto_retention_control_last_sig = (
            self._auto_retention_control_source_sig_locked()
        )
        if anchor_entry is not None and anchor_entry_hash is not None:
            self._set_auto_retention_control_anchor_stats(
                {
                    "sequence": int(anchor_entry["sequence"]),
                    "entry_hash": anchor_entry_hash,
                    "history_seq": anchor_history_seq,
                }
            )
            if witness_path is not None:
                self._set_auto_retention_control_witness_stats(
                    [anchor_entry], count=anchor_history_seq
                )
        return signed_state

    def _apply_auto_retention_control_state_locked(
        self,
        state: dict[str, Any],
        *,
        count_transition: bool,
        startup: bool,
    ) -> bool:
        """调用方需持有 `_auto_retention_lock`，把共享状态应用到当前进程调度状态。"""
        seq = int(state["sequence"])
        paused = bool(state["paused"])
        paused_at = state.get("paused_at")
        last_resumed_at = state.get("last_resumed_at")
        signature_algorithm = state.get("signature_algorithm")
        signature_key_id = state.get("key_id")
        signed_state = signature_algorithm == "ed25519" and isinstance(
            signature_key_id, str
        )
        with self._stats_lock:
            self._auto_retention_control_signed = signed_state
            self._auto_retention_control_signature_key_id = (
                signature_key_id if signed_state else None
            )
            was_paused = self.auto_retention_paused
            # 调度尚未启动时的状态同步（如启动期 run_startup_retention 内调用
            # status()）只恢复共享状态，不把暂停/恢复计为本进程的运行时转换；
            # 随后 start_auto_retention_scheduler() 会真正加载并启动调度。
            if startup or not self._auto_retention_started:
                self.auto_retention_paused = paused
                self.auto_retention_paused_at = paused_at if paused else None
                if last_resumed_at is not None:
                    self.auto_retention_last_resumed_at = last_resumed_at
                if paused:
                    self._auto_retention_next_run_monotonic = None
                    self._auto_retention_next_run_at = None
                    self._auto_retention_next_delay_seconds = None
                    self._auto_retention_backoff_active = False
                self._auto_retention_control_applied_seq = seq
                return was_paused != paused
            resumed = False
            if paused:
                changed = not was_paused
                if not was_paused:
                    self.auto_retention_paused = True
                    self.auto_retention_paused_at = paused_at or utc_now()
                    if count_transition:
                        self.auto_retention_pauses += 1
                    self._auto_retention_next_run_monotonic = None
                    self._auto_retention_next_run_at = None
                    self._auto_retention_next_delay_seconds = None
                    self._auto_retention_backoff_active = False
                elif self.auto_retention_paused_at is None and paused_at is not None:
                    self.auto_retention_paused_at = paused_at
            else:
                changed = was_paused
                if was_paused:
                    self.auto_retention_paused = False
                    self.auto_retention_paused_at = None
                    if last_resumed_at is not None:
                        self.auto_retention_last_resumed_at = last_resumed_at
                    elif count_transition:
                        self.auto_retention_last_resumed_at = utc_now()
                    if count_transition:
                        self.auto_retention_resumes += 1
                    resumed = True
                elif last_resumed_at is not None:
                    self.auto_retention_last_resumed_at = last_resumed_at
            self._auto_retention_control_applied_seq = seq
        if resumed:
            next_delay, jitter_seconds, backoff_active = (
                self._compute_auto_retention_delay()
            )
            self._schedule_auto_retention_next_run(
                next_delay,
                jitter_seconds=jitter_seconds,
                backoff_active=backoff_active,
            )
            logger.info(
                "audit auto retention scheduler resumed by shared control state: "
                "next_delay_seconds=%.6f backoff_active=%s",
                next_delay,
                backoff_active,
            )
        if changed and paused:
            logger.info("audit auto retention scheduler paused by shared control state")
        if changed:
            with self._auto_retention_cond:
                self._auto_retention_control_seq += 1
                self._auto_retention_cond.notify_all()
        return changed

    def _sync_auto_retention_control_from_file_locked(self, *, force: bool = False) -> bool:
        """调用方需持有 `_auto_retention_lock`；按状态文件序号增量同步当前进程状态。"""
        path = self.auto_retention_control_path
        if path is None:
            return False
        try:
            st = path.stat()
        except FileNotFoundError:
            try:
                self._ensure_auto_retention_control_anchor_absent_locked()
            except AuditRetentionError as exc:
                if not self._auto_retention_control_missing_reported:
                    self._auto_retention_control_missing_reported = True
                    self._record_auto_retention_control_sync_error(str(exc))
                return False
            if (
                self._auto_retention_control_seen
                and not self._auto_retention_control_missing_reported
            ):
                self._auto_retention_control_missing_reported = True
                self._record_auto_retention_control_sync_error(
                    "automatic retention control state file missing"
                )
            return False
        except OSError as exc:
            self._record_auto_retention_control_sync_error(
                f"automatic retention control state stat failed: {exc}"
            )
            return False
        sig = self._auto_retention_control_source_sig_locked()
        if not force and sig == self._auto_retention_control_last_sig:
            return False
        self._auto_retention_control_last_sig = sig
        try:
            state = self._read_auto_retention_control_state_locked()
        except AuditRetentionError as exc:
            self._record_auto_retention_control_sync_error(str(exc))
            return False
        if state is None:
            if (
                self._auto_retention_control_seen
                and not self._auto_retention_control_missing_reported
            ):
                self._auto_retention_control_missing_reported = True
                self._record_auto_retention_control_sync_error(
                    "automatic retention control state file missing"
                )
            return False
        seq = int(state["sequence"])
        if seq < self._auto_retention_control_applied_seq:
            self._record_auto_retention_control_sync_error(
                "automatic retention control state sequence rollback detected: "
                f"{seq} < {self._auto_retention_control_applied_seq}"
            )
            return False
        self._auto_retention_control_seen = True
        self._auto_retention_control_missing_reported = False
        with self._stats_lock:
            self.auto_retention_control_last_sync_error = None
        if seq == self._auto_retention_control_applied_seq:
            signature_algorithm = state.get("signature_algorithm")
            signature_key_id = state.get("key_id")
            signed_state = signature_algorithm == "ed25519" and isinstance(
                signature_key_id, str
            )
            with self._stats_lock:
                self._auto_retention_control_signed = signed_state
                self._auto_retention_control_signature_key_id = (
                    signature_key_id if signed_state else None
                )
            return False
        return self._apply_auto_retention_control_state_locked(
            state, count_transition=True, startup=False
        )

    def _sync_auto_retention_control_from_file(self) -> bool:
        if self.auto_retention_control_path is None:
            return False
        with self._auto_retention_lock:
            return self._sync_auto_retention_control_from_file_locked()

    def _load_auto_retention_control_state_for_start_locked(self) -> None:
        """启动调度前加载共享状态；文件损坏/缺失/回滚时失败关闭拒绝启动。"""
        path = self.auto_retention_control_path
        if path is None:
            return
        try:
            state = self._read_auto_retention_control_state_locked()
        except AuditRetentionError as exc:
            self._record_auto_retention_control_sync_error(str(exc))
            raise
        if state is None:
            if self._auto_retention_control_seen or self._auto_retention_control_applied_seq > 0:
                message = "automatic retention control state file missing"
                self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message)
            return
        seq = int(state["sequence"])
        if seq < self._auto_retention_control_applied_seq:
            message = (
                "automatic retention control state sequence rollback detected: "
                f"{seq} < {self._auto_retention_control_applied_seq}"
            )
            self._record_auto_retention_control_sync_error(message)
            raise AuditRetentionError(message)
        self._auto_retention_control_last_sig = (
            self._auto_retention_control_source_sig_locked()
        )
        self._auto_retention_control_seen = True
        self._auto_retention_control_missing_reported = False
        with self._stats_lock:
            self.auto_retention_control_last_sync_error = None
        self._apply_auto_retention_control_state_locked(
            state, count_transition=False, startup=True
        )

    def _shared_control_state_for_command_locked(self) -> dict[str, Any]:
        """调用方需持有跨进程控制锁与 `_auto_retention_lock`；读取并同步后返回共享状态。"""
        path = self.auto_retention_control_path
        if path is None:
            raise AuditRetentionError("automatic retention control path not configured")
        self._auto_retention_control_last_sig = (
            self._auto_retention_control_source_sig_locked()
        )
        try:
            state = self._read_auto_retention_control_state_locked()
        except AuditRetentionError as exc:
            self._record_auto_retention_control_sync_error(str(exc))
            raise
        if state is None:
            if (
                self._auto_retention_control_seen
                or self._auto_retention_control_applied_seq > 0
            ):
                message = "automatic retention control state file missing"
                if not self._auto_retention_control_missing_reported:
                    self._auto_retention_control_missing_reported = True
                    self._record_auto_retention_control_sync_error(message)
                raise AuditRetentionError(message)
            return {
                "version": 1,
                "sequence": 0,
                "paused": False,
                "paused_at": None,
                "last_resumed_at": None,
                "updated_at": None,
            }
        seq = int(state["sequence"])
        if seq < self._auto_retention_control_applied_seq:
            message = (
                "automatic retention control state sequence rollback detected: "
                f"{seq} < {self._auto_retention_control_applied_seq}"
            )
            self._record_auto_retention_control_sync_error(message)
            raise AuditRetentionError(message)
        self._auto_retention_control_last_sig = (
            self._auto_retention_control_source_sig_locked()
        )
        self._auto_retention_control_seen = True
        self._auto_retention_control_missing_reported = False
        with self._stats_lock:
            self.auto_retention_control_last_sync_error = None
        if seq > self._auto_retention_control_applied_seq:
            self._apply_auto_retention_control_state_locked(
                state, count_transition=True, startup=False
            )
        return state

    def _auto_retention_control_payload_locked(
        self,
        *,
        available: bool,
        changed: bool,
        reason: str,
        scheduler_running: bool,
    ) -> dict[str, Any]:
        """调用方需持有 `_stats_lock`，组装暂停/恢复接口响应。"""
        return {
            "available": available,
            "changed": changed,
            "reason": reason,
            "scheduler_running": scheduler_running,
            "paused": self.auto_retention_paused,
            "paused_at": self.auto_retention_paused_at,
            "last_resumed_at": self.auto_retention_last_resumed_at,
            "pauses": self.auto_retention_pauses,
            "resumes": self.auto_retention_resumes,
            "control_shared": self.auto_retention_control_path is not None,
            "control_sequence": self._auto_retention_control_applied_seq,
            "control_signature_required": self._auto_retention_control_signature_required(),
            "control_signed": self._auto_retention_control_signed,
            "control_signature_key_id": self._auto_retention_control_signature_key_id,
            "control_anchor_configured": (
                self.auto_retention_control_anchor_path is not None
            ),
            "control_anchor_sequence": self._auto_retention_control_anchor_sequence,
            "control_anchor_hash": self._auto_retention_control_anchor_hash,
            "control_witness_configured": (
                self.auto_retention_control_witness_path is not None
            ),
            "control_witness_sequence": self._auto_retention_control_witness_sequence,
            "control_witness_hash": self._auto_retention_control_witness_hash,
            "control_witness_entries": self._auto_retention_control_witness_entries,
            "control_witness_pin_configured": (
                self.auto_retention_control_witness_pin_path is not None
            ),
            "control_witness_pin_sequence": (
                self._auto_retention_control_witness_pin_sequence
            ),
            "control_witness_pin_hash": self._auto_retention_control_witness_pin_hash,
            "control_witness_pin_entries": (
                self._auto_retention_control_witness_pin_entries
            ),
            "control_witness_pin_lag_entries": (
                max(
                    0,
                    self._auto_retention_control_anchor_entries
                    - self._auto_retention_control_witness_pin_entries,
                )
                if self._auto_retention_control_witness_pin_entries > 0
                else 0
            ),
            "next_run_at": self._auto_retention_next_run_at,
            "next_delay_seconds": self._auto_retention_next_delay_seconds,
            "backoff_active": self._auto_retention_backoff_active,
        }

    def pause_auto_retention_scheduler(self) -> dict[str, Any]:
        """暂停运行中的自动对账调度：清空下一周期截止时间，线程保留等待恢复。"""
        if not (
            self.auto_retention_interval_seconds > 0
            and self.path is not None
            and self.enabled
        ):
            with self._stats_lock:
                return self._auto_retention_control_payload_locked(
                    available=False,
                    changed=False,
                    reason="automatic retention scheduler not enabled",
                    scheduler_running=False,
                )
        with self._auto_retention_lock:
            thread = self._auto_retention_thread
            running = bool(thread is not None and thread.is_alive())
            if not running:
                with self._stats_lock:
                    return self._auto_retention_control_payload_locked(
                        available=False,
                        changed=False,
                        reason="automatic retention scheduler not running",
                        scheduler_running=False,
                    )
            if self.auto_retention_control_path is not None:
                assert self.auto_retention_control_lock_path is not None
                with _interprocess_lock(self.auto_retention_control_lock_path):
                    state = self._shared_control_state_for_command_locked()
                    if state["paused"]:
                        with self._stats_lock:
                            data = self._auto_retention_control_payload_locked(
                                available=True,
                                changed=False,
                                reason="already paused",
                                scheduler_running=True,
                            )
                        changed = False
                    else:
                        now = utc_now()
                        new_state = {
                            "version": 1,
                            "sequence": int(state["sequence"]) + 1,
                            "paused": True,
                            "paused_at": now,
                            "last_resumed_at": state.get("last_resumed_at"),
                            "updated_at": now,
                        }
                        new_state = self._write_auto_retention_control_state_locked(
                            new_state
                        )
                        self._apply_auto_retention_control_state_locked(
                            new_state, count_transition=True, startup=False
                        )
                        with self._stats_lock:
                            data = self._auto_retention_control_payload_locked(
                                available=True,
                                changed=True,
                                reason="paused",
                                scheduler_running=True,
                            )
                        changed = True
                if changed:
                    logger.info(
                        "audit auto retention scheduler paused (shared control sequence=%s)",
                        new_state["sequence"],
                    )
                return data
            with self._stats_lock:
                if self.auto_retention_paused:
                    data = self._auto_retention_control_payload_locked(
                        available=True,
                        changed=False,
                        reason="already paused",
                        scheduler_running=True,
                    )
                    changed = False
                else:
                    self.auto_retention_paused = True
                    self.auto_retention_paused_at = utc_now()
                    self.auto_retention_pauses += 1
                    self._auto_retention_next_run_monotonic = None
                    self._auto_retention_next_run_at = None
                    self._auto_retention_next_delay_seconds = None
                    self._auto_retention_backoff_active = False
                    data = self._auto_retention_control_payload_locked(
                        available=True,
                        changed=True,
                        reason="paused",
                        scheduler_running=True,
                    )
                    changed = True
            if changed:
                with self._auto_retention_cond:
                    self._auto_retention_control_seq += 1
                    self._auto_retention_cond.notify_all()
        if changed:
            logger.info("audit auto retention scheduler paused")
        return data

    def resume_auto_retention_scheduler(self) -> dict[str, Any]:
        """恢复已暂停的自动对账调度：按当前退避与抖动重新计算下一周期并唤醒等待。"""
        if not (
            self.auto_retention_interval_seconds > 0
            and self.path is not None
            and self.enabled
        ):
            with self._stats_lock:
                return self._auto_retention_control_payload_locked(
                    available=False,
                    changed=False,
                    reason="automatic retention scheduler not enabled",
                    scheduler_running=False,
                )
        with self._auto_retention_lock:
            thread = self._auto_retention_thread
            running = bool(thread is not None and thread.is_alive())
            if not running:
                with self._stats_lock:
                    return self._auto_retention_control_payload_locked(
                        available=False,
                        changed=False,
                        reason="automatic retention scheduler not running",
                        scheduler_running=False,
                    )
            if self.auto_retention_control_path is not None:
                assert self.auto_retention_control_lock_path is not None
                with _interprocess_lock(self.auto_retention_control_lock_path):
                    state = self._shared_control_state_for_command_locked()
                    if not state["paused"]:
                        with self._stats_lock:
                            data = self._auto_retention_control_payload_locked(
                                available=True,
                                changed=False,
                                reason="not paused",
                                scheduler_running=True,
                            )
                        changed = False
                    else:
                        now = utc_now()
                        new_state = {
                            "version": 1,
                            "sequence": int(state["sequence"]) + 1,
                            "paused": False,
                            "paused_at": None,
                            "last_resumed_at": now,
                            "updated_at": now,
                        }
                        new_state = self._write_auto_retention_control_state_locked(
                            new_state
                        )
                        self._apply_auto_retention_control_state_locked(
                            new_state, count_transition=True, startup=False
                        )
                        with self._stats_lock:
                            data = self._auto_retention_control_payload_locked(
                                available=True,
                                changed=True,
                                reason="resumed",
                                scheduler_running=True,
                            )
                        changed = True
                if changed:
                    logger.info(
                        "audit auto retention scheduler resumed (shared control sequence=%s): "
                        "next_delay_seconds=%s backoff_active=%s",
                        new_state["sequence"],
                        data.get("next_delay_seconds"),
                        data.get("backoff_active"),
                    )
                return data
            with self._stats_lock:
                was_paused = self.auto_retention_paused
                if not was_paused:
                    data = self._auto_retention_control_payload_locked(
                        available=True,
                        changed=False,
                        reason="not paused",
                        scheduler_running=True,
                    )
                else:
                    self.auto_retention_paused = False
                    self.auto_retention_paused_at = None
                    self.auto_retention_last_resumed_at = utc_now()
                    self.auto_retention_resumes += 1
                    data = {}
            if was_paused:
                next_delay, jitter_seconds, backoff_active = (
                    self._compute_auto_retention_delay()
                )
                self._schedule_auto_retention_next_run(
                    next_delay,
                    jitter_seconds=jitter_seconds,
                    backoff_active=backoff_active,
                )
                with self._stats_lock:
                    data = self._auto_retention_control_payload_locked(
                        available=True,
                        changed=True,
                        reason="resumed",
                        scheduler_running=True,
                    )
                with self._auto_retention_cond:
                    self._auto_retention_control_seq += 1
                    self._auto_retention_cond.notify_all()
        if was_paused:
            logger.info(
                "audit auto retention scheduler resumed: next_delay_seconds=%.6f "
                "backoff_active=%s",
                next_delay,
                backoff_active,
            )
        return data

    def _auto_retention_loop(self, stop_event: threading.Event) -> None:
        """周期自动对账线程主体：等待间隔后执行一次对账，失败记录后继续等待下一周期。

        支持运行时暂停/恢复：暂停时线程在条件变量上等待，不执行对账也不触发
        overdue/降级；恢复后按重新调度的截止时间继续。失败后按连续失败次数计算
        指数退避（可由上限截断），成功后退避自动清零；每次调度等待可叠加随机抖动。
        配置共享控制文件时按短间隔轮询并同步其它进程写入的暂停/恢复状态。
        """
        shared_control = self.auto_retention_control_path is not None
        while not stop_event.is_set():
            if shared_control:
                self._sync_auto_retention_control_from_file()
            with self._auto_retention_cond:
                if stop_event.is_set():
                    return
                with self._stats_lock:
                    paused = self.auto_retention_paused
                    deadline = self._auto_retention_next_run_monotonic
                if paused:
                    if shared_control:
                        self._auto_retention_cond.wait(
                            AUTO_RETENTION_CONTROL_POLL_SECONDS
                        )
                    else:
                        self._auto_retention_cond.wait()
                    continue
                if deadline is not None:
                    remaining = deadline - time.monotonic()
                    if remaining > 0:
                        seq = self._auto_retention_control_seq
                        wait_timeout = (
                            min(remaining, AUTO_RETENTION_CONTROL_POLL_SECONDS)
                            if shared_control
                            else remaining
                        )
                        self._auto_retention_cond.wait(wait_timeout)
                        if stop_event.is_set():
                            return
                        if shared_control or self._auto_retention_control_seq != seq:
                            continue
                        continue
            started_mono = time.monotonic()
            with self._stats_lock:
                self.auto_retention_last_started_at = utc_now()
            try:
                self.auto_reconcile_retention()
            except AuditRetentionError:
                pass
            except Exception as exc:  # pragma: no cover - 防御性兜底，避免后台线程静默退出
                logger.error("audit auto retention loop unexpected error: %s", exc)
            finally:
                duration = max(0.0, time.monotonic() - started_mono)
                with self._stats_lock:
                    self.auto_retention_last_duration_seconds = round(duration, 6)
            if stop_event.is_set():
                break
            with self._auto_retention_lock:
                if shared_control:
                    self._sync_auto_retention_control_from_file_locked()
                with self._stats_lock:
                    paused = self.auto_retention_paused
                if paused:
                    continue
                next_delay, jitter_seconds, backoff_active = (
                    self._compute_auto_retention_delay()
                )
                self._schedule_auto_retention_next_run(
                    next_delay,
                    jitter_seconds=jitter_seconds,
                    backoff_active=backoff_active,
                )

    def start_auto_retention_scheduler(self) -> bool:
        """按配置启动周期自动对账后台守护线程；未启用、未配置路径或已运行时返回 False。"""
        if self.auto_retention_interval_seconds <= 0:
            return False
        if self.path is None or not self.enabled:
            return False
        with self._auto_retention_lock:
            existing = self._auto_retention_thread
            if existing is not None and existing.is_alive():
                return False
            stop_event = threading.Event()
            thread = threading.Thread(
                target=self._auto_retention_loop,
                args=(stop_event,),
                name="audit-retention-auto",
                daemon=True,
            )
            with self._stats_lock:
                self.auto_retention_paused = False
                self.auto_retention_paused_at = None
            if self.auto_retention_control_path is not None:
                self._load_auto_retention_control_state_for_start_locked()
            self._auto_retention_stop = stop_event
            self._auto_retention_thread = thread
            with self._stats_lock:
                paused_at_start = self.auto_retention_paused
            if not paused_at_start:
                initial_delay, initial_jitter, initial_backoff = (
                    self._compute_auto_retention_delay()
                )
                self._schedule_auto_retention_next_run(
                    initial_delay,
                    jitter_seconds=initial_jitter,
                    backoff_active=initial_backoff,
                )
            else:
                self._clear_auto_retention_next_run()
            with self._stats_lock:
                self._auto_retention_started = True
                self.auto_retention_scheduler_started_at = utc_now()
            try:
                thread.start()
            except Exception:
                self._auto_retention_stop = None
                self._auto_retention_thread = None
                with self._stats_lock:
                    self._auto_retention_started = False
                    self.auto_retention_scheduler_started_at = None
                    self.auto_retention_last_jitter_seconds = None
                    self.auto_retention_paused = False
                    self.auto_retention_paused_at = None
                self._clear_auto_retention_next_run()
                raise
        logger.info(
            "audit auto retention scheduler started: interval_seconds=%d "
            "overdue_grace_seconds=%d jitter_seconds=%d backoff_max_seconds=%d "
            "history_size=%d control_shared=%s",
            self.auto_retention_interval_seconds,
            self.auto_retention_overdue_grace_seconds,
            self.auto_retention_jitter_seconds,
            self.auto_retention_backoff_max_seconds,
            self.auto_retention_history_size,
            self.auto_retention_control_path is not None,
        )
        return True

    def stop_auto_retention_scheduler(self, timeout: float = 5.0) -> bool:
        """停止周期自动对账线程并等待退出；返回线程是否已停止。"""
        with self._auto_retention_lock:
            thread = self._auto_retention_thread
            stop_event = self._auto_retention_stop
            self._auto_retention_stop = None
        if stop_event is not None:
            stop_event.set()
        with self._auto_retention_cond:
            self._auto_retention_control_seq += 1
            self._auto_retention_cond.notify_all()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout)
        stopped = thread is None or not thread.is_alive()
        with self._auto_retention_lock:
            if stopped and self._auto_retention_thread is thread:
                self._auto_retention_thread = None
        if stopped:
            self._clear_auto_retention_next_run()
            with self._stats_lock:
                self.auto_retention_paused = False
                self.auto_retention_paused_at = None
        if stopped and thread is not None:
            logger.info("audit auto retention scheduler stopped")
        return stopped

    def _ensure_retention_consistent_locked(self) -> None:
        """写入前确认保留清单有效，并在轮转失败遗留未登记归档段时自动收敛。"""
        if self.path is None or self.retention_manifest_path is None:
            return
        manifest_path = self.retention_manifest_path
        if manifest_path.exists():
            info = self._load_retention_manifest_info_locked()
            if info.get("valid") is not True:
                raise ValueError(
                    f"retention manifest invalid: {info.get('reason') or 'unknown error'}"
                )
            active_names = set(info.get("active_segments") or [])
            filesystem_names = {path.name for path in self._segment_paths()}
            missing = active_names - filesystem_names
            if missing:
                raise OSError(
                    f"retention manifest active segment missing: {sorted(missing)[0]}"
                )
            if active_names != filesystem_names:
                self._reconcile_retention_locked()
        elif self._retention_policy_enabled() and self._segment_paths():
            self._reconcile_retention_locked()

    def _apply_retention_after_rotation_locked(self) -> None:
        if self.retention_manifest_path is None:
            return
        self._reconcile_retention_locked()

    def _read_segment_paths_locked(self) -> list[Path]:
        """摘要/明细读取只遍历有效保留清单登记的归档段，避免读到待清理残留段。"""
        if self.path is None or self.retention_manifest_path is None:
            return self._segment_paths()
        if not self.retention_manifest_path.exists():
            return self._segment_paths()
        info = self._load_retention_manifest_info_locked()
        if info.get("valid") is True:
            paths: list[Path] = []
            for name in info.get("active_segments") or []:
                segment = self.path.with_name(str(name))
                if segment.exists():
                    paths.append(segment)
            return paths
        return self._segment_paths()

    def _append_anchor_history(self, anchor: dict[str, Any]) -> tuple[bool, str | None]:
        """将本次锚点快照追加到历史链；失败返回错误文本，由调用方按锚点失败处理。"""
        if self.anchor_history_path is None:
            return True, None
        if self.anchor_history_error:
            return False, self.anchor_history_error
        try:
            history_seq = 1
            prev_hash = GENESIS_HASH
            last_line = _read_last_nonempty_line(self.anchor_history_path)
            if last_line is not None:
                last = json.loads(last_line)
                if not isinstance(last, dict):
                    raise ValueError("last history entry is not a JSON object")
                last_seq = last.get("history_seq")
                last_hash = last.get("entry_hash")
                if not _is_seq(last_seq) or not _is_hex64(last_hash):
                    raise ValueError("last history entry is malformed")
                history_seq = int(last_seq) + 1
                prev_hash = str(last_hash)
            entry: dict[str, Any] = {
                "version": 1,
                "history_seq": history_seq,
                "prev_hash": prev_hash,
                "recorded_at": utc_now(),
                "anchor": anchor,
            }
            entry["entry_hash"] = _compute_entry_hash(entry, self.hmac_key)
            self.anchor_history_path.parent.mkdir(parents=True, exist_ok=True)
            with self.anchor_history_path.open("a", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            try:
                _fsync_directory(self.anchor_history_path.parent)
            except OSError as exc:
                raise OSError(f"anchor history directory fsync failed: {exc}") from exc
            return True, None
        except Exception as exc:
            return False, str(exc)

    def _write_anchor(self, seq: int, head_hash: str) -> bool:
        """原子写入最新链头锚点；失败计入运行时计数并返回 False，不回滚已写入的审计记录。"""
        if self.anchor_path is None:
            return True
        anchor: dict[str, Any] = {
            "version": 1,
            "seq": seq,
            "head_hash": head_hash,
            "algorithm": self.algorithm,
            "updated_at": utc_now(),
        }
        if self.signing_key is not None:
            anchor["signature_algorithm"] = "ed25519"
            anchor["key_id"] = self.signing_key_id
            anchor["public_key"] = self.public_key_b64
            anchor["signature"] = _compute_ed25519_signature(anchor, self.signing_key)
        elif self.signing_requested:
            self._note_failure(self.signing_error or "audit signing key unavailable", kind="anchor")
            return False
        elif self.hmac_key:
            anchor["signature"] = _compute_anchor_signature(anchor, self.hmac_key)
        tmp_path = self.anchor_path.with_name(
            f".{self.anchor_path.name}.tmp.{os.getpid()}.{threading.get_ident()}"
        )
        anchor_dir_sync_error: OSError | None = None
        try:
            self.anchor_path.parent.mkdir(parents=True, exist_ok=True)
            with tmp_path.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(json.dumps(anchor, ensure_ascii=False, separators=(",", ":")) + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.anchor_path)
            try:
                _fsync_directory(self.anchor_path.parent)
            except OSError as exc:
                # 锚点替换已可见但目录项未确认落盘：仍尽力保持锚点历史与当前锚点一致，
                # 同时按锚点失败失败关闭，避免后续成功写入造成历史链 anchor seq 跳号。
                anchor_dir_sync_error = OSError(f"audit anchor directory fsync failed: {exc}")
        except OSError as exc:
            self._note_failure(str(exc), kind="anchor")
            logger.warning("audit anchor write failed: %s", exc)
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            return False
        if anchor_dir_sync_error is not None:
            message = str(anchor_dir_sync_error)
            if self.anchor_history_path is not None:
                history_ok, history_error = self._append_anchor_history(anchor)
                if not history_ok:
                    message = f"{message}; anchor history write failed: {history_error}"
            self._note_failure(message, kind="anchor")
            logger.warning("audit anchor write failed: %s", message)
            return False
        if self.anchor_history_path is not None:
            history_ok, history_error = self._append_anchor_history(anchor)
            if not history_ok:
                message = f"anchor history write failed: {history_error}"
                self._note_failure(message, kind="anchor")
                logger.warning("%s", message)
                return False
        with self._stats_lock:
            self.anchor_writes += 1
        return True

    def record(self, entry: dict[str, Any]) -> bool:
        """刷新吊销列表后写入一条审计记录；配置、吊销或写入失败返回 False。"""
        with self._crypto_lock:
            self._refresh_revocation_list_locked()
            return self._record_locked(entry)

    def _rollback_failed_append(self, previous_size: int) -> None:
        """fsync 失败时尽力把当前审计文件截回追加前长度，避免留下未同步记录。"""
        if self.path is None:
            return
        try:
            with self.path.open("r+b") as handle:
                handle.truncate(previous_size)
                handle.flush()
                try:
                    os.fsync(handle.fileno())
                except OSError:
                    pass
        except OSError:
            pass

    def _record_locked(self, entry: dict[str, Any]) -> bool:
        if self.path is None:
            if self.fail_closed:
                self._note_failure(
                    self.last_error or "AUDIT_FAIL_CLOSED requires AUDIT_LOG_PATH",
                    kind="write",
                )
                return False
            return True
        if self.signing_requested and self.signing_key is None:
            self._note_failure(self.signing_error or "audit signing key unavailable", kind="write")
            return False
        if self.trust_store_error:
            self._note_failure(self.trust_store_error, kind="write")
            return False
        if self.revoked_store_error:
            self._note_failure(self.revoked_store_error, kind="write")
            return False
        if self.revocation_list_error:
            self._note_failure(self.revocation_list_error, kind="write")
            return False
        if self.anchor_history_error:
            self._note_failure(self.anchor_history_error, kind="write")
            return False
        if self.retention_error:
            self._note_failure(self.retention_error, kind="write")
            return False
        if not self.enabled or self._lock_path is None:
            message = self.last_error or "audit log not initialized"
            self._note_failure(message, kind="write")
            return False
        try:
            payload = dict(entry)
            with self._lock:
                with _interprocess_lock(self._lock_path):
                    self._ensure_retention_consistent_locked()
                    next_seq = 1
                    prev_hash = GENESIS_HASH
                    last_entry = self._last_chain_entry()
                    if last_entry is not None:
                        next_seq = int(last_entry["seq"]) + 1
                        prev_hash = str(last_entry["entry_hash"])

                    payload["seq"] = next_seq
                    payload["prev_hash"] = prev_hash
                    payload["entry_hash"] = _compute_entry_hash(payload, self.hmac_key)
                    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
                    line_bytes = len((line + "\n").encode("utf-8"))
                    if self.min_free_bytes > 0:
                        try:
                            disk_free_bytes = int(shutil.disk_usage(self.path.parent).free)
                        except OSError as exc:
                            message = (
                                "audit storage check failed: unable to determine free disk space"
                            )
                            self._note_failure(message, kind="write")
                            logger.warning(
                                "audit write refused: %s (%s)", message, type(exc).__name__
                            )
                            return False
                        if disk_free_bytes < self.min_free_bytes + line_bytes:
                            message = (
                                f"audit storage free bytes {disk_free_bytes} below minimum "
                                f"reserve {self.min_free_bytes} plus record {line_bytes} bytes"
                            )
                            self._note_failure(message, kind="write")
                            logger.warning("audit write refused: %s", message)
                            return False
                    if self.max_bytes > 0 and self.path.exists():
                        try:
                            current_size = self.path.stat().st_size
                        except OSError:
                            current_size = 0
                        if current_size > 0 and current_size + line_bytes > self.max_bytes:
                            self.path.replace(self._next_segment_path())
                            if self.fsync:
                                try:
                                    _fsync_directory(self.path.parent)
                                except OSError as exc:
                                    raise OSError(
                                        f"audit directory fsync failed: {exc}"
                                    ) from exc
                            self._apply_retention_after_rotation_locked()
                    previous_size = 0
                    if self.fsync:
                        previous_size = self.path.stat().st_size if self.path.exists() else 0
                    sync_error: OSError | None = None
                    sync_label = "audit fsync failed"
                    with self.path.open("a", encoding="utf-8", newline="\n") as handle:
                        handle.write(line + "\n")
                        if self.fsync:
                            handle.flush()
                            try:
                                os.fsync(handle.fileno())
                            except OSError as exc:
                                sync_error = exc
                    if sync_error is None and self.fsync:
                        try:
                            _fsync_directory(self.path.parent)
                        except OSError as exc:
                            sync_error = exc
                            sync_label = "audit directory fsync failed"
                    if sync_error is not None:
                        self._rollback_failed_append(previous_size)
                        raise OSError(f"{sync_label}: {sync_error}") from sync_error
                    anchor_ok = self._write_anchor(next_seq, str(payload["entry_hash"]))
        except Exception as exc:  # 审计异常必须转为可观测失败，不能悄无声息丢记录
            self._note_failure(str(exc), kind="write")
            logger.warning("audit write failed: %s", exc)
            return False
        with self._stats_lock:
            self.records_written += 1
            if anchor_ok:
                self.consecutive_failures = 0
        return anchor_ok

    def _evaluate_anchor(
        self,
        result: dict[str, Any],
        *,
        exists: bool,
        raw: str | None,
        read_error: str | None,
    ) -> dict[str, Any]:
        self.refresh_revocation_list()
        info: dict[str, Any] = {
            "configured": self.anchor_path is not None,
            "exists": exists,
            "valid": True,
            "seq": None,
            "head_hash": None,
            "algorithm": None,
            "updated_at": None,
            "reason": "disabled" if self.anchor_path is None else None,
        }
        if self.anchor_path is None:
            info["valid"] = None
            return info
        if self.revocation_list_error:
            crl_current_revoked = bool(
                self._loaded_key_id is not None
                and self.revocation_list_error.endswith(
                    f"current signing key_id is revoked: {self._loaded_key_id}"
                )
            )
            if not crl_current_revoked:
                info["valid"] = False
                info["reason"] = "revocation list invalid"
                return info
        if read_error:
            info["valid"] = False
            info["reason"] = "anchor read failed"
            return info
        if not exists:
            if result["chained_entries"] == 0:
                info["reason"] = "empty"
            else:
                info["valid"] = False
                info["reason"] = "anchor missing"
            return info
        try:
            anchor = json.loads(raw or "")
        except json.JSONDecodeError:
            info["valid"] = False
            info["reason"] = "anchor invalid JSON"
            return info
        if not isinstance(anchor, dict):
            info["valid"] = False
            info["reason"] = "anchor malformed"
            return info

        seq = anchor.get("seq")
        head_hash = anchor.get("head_hash")
        algorithm = anchor.get("algorithm")
        info["seq"] = seq if _is_seq(seq) else None
        info["head_hash"] = head_hash if _is_hex64(head_hash) else None
        info["algorithm"] = algorithm if isinstance(algorithm, str) else None
        info["updated_at"] = anchor.get("updated_at") if isinstance(anchor.get("updated_at"), str) else None
        anchor_sig_alg = anchor.get("signature_algorithm")
        anchor_key_id = anchor.get("key_id")
        anchor_public_key = anchor.get("public_key")
        if self.signing_key is not None or self.trusted_public_keys or anchor_sig_alg is not None:
            info["signature_algorithm"] = anchor_sig_alg if isinstance(anchor_sig_alg, str) else None
            info["key_id"] = anchor_key_id if isinstance(anchor_key_id, str) else None
            info["public_key"] = anchor_public_key if isinstance(anchor_public_key, str) else None
        if not _is_seq(seq) or not _is_hex64(head_hash):
            info["valid"] = False
            info["reason"] = "anchor malformed"
            return info
        if algorithm != self.algorithm:
            info["valid"] = False
            info["reason"] = "anchor algorithm mismatch"
            return info
        if anchor_sig_alg == "ed25519":
            if isinstance(anchor_key_id, str) and anchor_key_id in self.revoked_key_ids:
                info["valid"] = False
                info["reason"] = "anchor signing key revoked"
                return info
            verify_key: Ed25519PublicKey | None = None
            expected_public_b64: str | None = None
            if self.signing_key is not None and anchor_key_id == self.signing_key_id:
                verify_key = self.signing_key.public_key()
                expected_public_b64 = self.public_key_b64
            elif isinstance(anchor_key_id, str) and anchor_key_id in self.trusted_public_keys:
                trusted_raw, trusted_b64 = self.trusted_public_keys[anchor_key_id]
                verify_key = Ed25519PublicKey.from_public_bytes(trusted_raw)
                expected_public_b64 = trusted_b64
            else:
                info["valid"] = False
                info["reason"] = (
                    "anchor signing key mismatch"
                    if self.signing_key is not None
                    else "anchor signing key unavailable"
                )
                return info
            if (
                isinstance(anchor_public_key, str)
                and expected_public_b64 is not None
                and anchor_public_key != expected_public_b64
            ):
                info["valid"] = False
                info["reason"] = "anchor public key mismatch"
                return info
            if not _verify_ed25519_signature(anchor, anchor.get("signature"), verify_key):
                info["valid"] = False
                info["reason"] = "anchor signature invalid"
                return info
        elif self.signing_key is not None:
            info["valid"] = False
            info["reason"] = "anchor signature algorithm mismatch"
            return info
        elif anchor_sig_alg is not None:
            info["valid"] = False
            info["reason"] = "anchor signing key unavailable"
            return info
        elif self.hmac_key:
            signature = anchor.get("signature")
            if not _is_hex64(signature):
                info["valid"] = False
                info["reason"] = "anchor signature missing"
                return info
            expected_signature = _compute_anchor_signature(anchor, self.hmac_key)
            if not hmac.compare_digest(expected_signature, str(signature)):
                info["valid"] = False
                info["reason"] = "anchor signature invalid"
                return info

        last_seq = result["last_seq"]
        audit_head = result["head_hash"]
        if last_seq is None or seq > last_seq:
            info["valid"] = False
            info["reason"] = "anchor ahead of audit head"
        elif seq < last_seq:
            info["valid"] = False
            info["reason"] = "anchor behind audit head"
        elif head_hash != audit_head:
            info["valid"] = False
            info["reason"] = "anchor head mismatch"
        else:
            info["reason"] = "ok"
        return info

    def _evaluate_anchor_history(
        self,
        result: dict[str, Any],
        *,
        anchor_exists: bool,
        anchor_raw: str | None,
        anchor_read_error: str | None,
        exists: bool,
        raw: str | None,
        read_error: str | None,
    ) -> dict[str, Any]:
        """校验锚点历史链，并检测当前锚点/审计链是否被回滚到旧快照。"""
        info: dict[str, Any] = {
            "configured": self.anchor_history_path is not None,
            "exists": exists if self.anchor_history_path is not None else False,
            "valid": None,
            "entries": 0,
            "first_seq": None,
            "last_seq": None,
            "head_hash": None,
            "reason": "disabled",
        }
        if self.anchor_history_path is None:
            return info
        info["valid"] = False
        if self.anchor_history_error:
            info["reason"] = "anchor history configuration invalid"
            return info
        if read_error:
            info["reason"] = "anchor history read failed"
            return info
        if not exists:
            if result["chained_entries"] == 0 and not anchor_exists:
                info["valid"] = True
                info["reason"] = "empty"
            else:
                info["reason"] = "anchor history missing"
            return info
        lines = [
            (line_no, line.strip())
            for line_no, line in enumerate((raw or "").splitlines(), start=1)
            if line.strip()
        ]
        if not lines:
            if result["chained_entries"] == 0 and not anchor_exists:
                info["valid"] = True
                info["reason"] = "empty"
            else:
                info["reason"] = "anchor history empty"
            return info

        expected_history_seq = 1
        expected_prev_hash = GENESIS_HASH
        previous_anchor_seq: int | None = None
        last_anchor: dict[str, Any] | None = None
        for line_no, line in lines:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                info["reason"] = f"anchor history invalid JSON at line {line_no}"
                return info
            if not isinstance(entry, dict):
                info["reason"] = f"anchor history malformed at line {line_no}"
                return info
            if entry.get("version") != 1:
                info["reason"] = f"anchor history unsupported version at line {line_no}"
                return info
            history_seq = entry.get("history_seq")
            prev_hash = entry.get("prev_hash")
            entry_hash = entry.get("entry_hash")
            anchor_obj = entry.get("anchor")
            if not _is_seq(history_seq):
                info["reason"] = f"anchor history invalid history_seq at line {line_no}"
                return info
            if not _is_hex64(prev_hash):
                info["reason"] = f"anchor history invalid prev_hash at line {line_no}"
                return info
            if not _is_hex64(entry_hash):
                info["reason"] = f"anchor history invalid entry_hash at line {line_no}"
                return info
            if not isinstance(anchor_obj, dict):
                info["reason"] = f"anchor history malformed anchor at line {line_no}"
                return info
            if history_seq != expected_history_seq:
                info["reason"] = (
                    f"anchor history seq mismatch at line {line_no}: "
                    f"expected {expected_history_seq}, got {history_seq}"
                )
                return info
            if prev_hash != expected_prev_hash:
                info["reason"] = f"anchor history prev_hash mismatch at line {line_no}"
                return info
            expected_hash = _compute_entry_hash(entry, self.hmac_key)
            if not hmac.compare_digest(expected_hash, str(entry_hash)):
                info["reason"] = f"anchor history entry_hash mismatch at line {line_no}"
                return info
            anchor_seq = anchor_obj.get("seq")
            anchor_head = anchor_obj.get("head_hash")
            anchor_algorithm = anchor_obj.get("algorithm")
            if (
                not _is_seq(anchor_seq)
                or not _is_hex64(anchor_head)
                or not isinstance(anchor_algorithm, str)
            ):
                info["reason"] = f"anchor history malformed anchor at line {line_no}"
                return info
            if anchor_algorithm != self.algorithm:
                info["reason"] = f"anchor history algorithm mismatch at line {line_no}"
                return info
            if previous_anchor_seq is not None and anchor_seq != previous_anchor_seq + 1:
                info["reason"] = (
                    f"anchor history anchor seq gap at line {line_no}: "
                    f"expected {previous_anchor_seq + 1}, got {anchor_seq}"
                )
                return info
            previous_anchor_seq = int(anchor_seq)
            last_anchor = anchor_obj
            info["entries"] += 1
            if info["first_seq"] is None:
                info["first_seq"] = int(anchor_seq)
            info["last_seq"] = int(anchor_seq)
            info["head_hash"] = str(anchor_head)
            expected_history_seq += 1
            expected_prev_hash = str(entry_hash)

        if anchor_read_error:
            info["reason"] = "anchor history cannot compare: anchor read failed"
            return info
        if not anchor_exists:
            info["reason"] = "anchor missing"
            return info
        try:
            current_anchor = json.loads(anchor_raw or "")
        except json.JSONDecodeError:
            info["reason"] = "anchor invalid JSON"
            return info
        if not isinstance(current_anchor, dict):
            info["reason"] = "anchor malformed"
            return info
        current_seq = current_anchor.get("seq")
        current_head = current_anchor.get("head_hash")
        if not _is_seq(current_seq) or not _is_hex64(current_head):
            info["reason"] = "anchor malformed"
            return info
        if info["last_seq"] > int(current_seq):
            info["reason"] = "anchor rollback detected"
            return info
        if info["last_seq"] < int(current_seq):
            info["reason"] = "anchor history behind anchor"
            return info
        if info["head_hash"] != current_head:
            info["reason"] = "anchor history head mismatch"
            return info
        if last_anchor != current_anchor:
            info["reason"] = "anchor history tail mismatch"
            return info
        audit_last_seq = result["last_seq"]
        if audit_last_seq is None or info["last_seq"] > audit_last_seq:
            info["reason"] = "anchor history ahead of audit head"
            return info
        info["valid"] = True
        info["reason"] = "ok"
        return info

    def _verify_impl(
        self,
        collect_entries: bool = False,
        collect_anchor_evidence: bool = False,
        entry_callback: Any | None = None,
    ) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any] | None]:
        """校验全部归档段与当前文件；collect_entries 为真时同时收集解析后的全部条目。

        collect_anchor_evidence 为真时同时在读锁内收集锚点与锚点历史原始证据，供离线证据包重放校验。
        entry_callback 非空时按读取顺序把每个解析出的 JSON 对象条目交给回调（用于内存有界的流式导出）。
        """
        result: dict[str, Any] = {
            "enabled": self.enabled,
            "valid": True,
            "algorithm": self.algorithm,
            "checked_at": utc_now(),
            "checked_lines": 0,
            "chained_entries": 0,
            "legacy_entries": 0,
            "invalid_entries": 0,
            "first_seq": None,
            "last_seq": None,
            "head_hash": None,
            "max_bytes": self.max_bytes,
            "segment_count": 0,
            "segments": [],
            "anchor": {
                "configured": self.anchor_path is not None,
                "exists": False,
                "valid": None if self.anchor_path is None else True,
                "seq": None,
                "head_hash": None,
                "algorithm": None,
                "updated_at": None,
                "reason": "disabled" if self.anchor_path is None else "not checked",
            },
            "anchor_history": {
                "configured": self.anchor_history_path is not None,
                "exists": False,
                "valid": None if self.anchor_history_path is None else True,
                "entries": 0,
                "first_seq": None,
                "last_seq": None,
                "head_hash": None,
                "reason": "disabled" if self.anchor_history_path is None else "not checked",
            },
            "retention": {
                "configured": self._retention_policy_enabled(),
                "policy_segments": self.retention_segments,
                "policy_max_bytes": self.retention_max_bytes,
                "policy_max_age_seconds": self.retention_max_age_seconds,
                "manifest_exists": False,
                "version": None,
                "algorithm": None,
                "valid": None
                if not self._retention_policy_enabled()
                else True,
                "retained_from_seq": None,
                "retained_from_prev_hash": None,
                "active_segments": [],
                "manifest_policy_segments": None,
                "manifest_policy_max_bytes": None,
                "retained_bytes": None,
                "manifest_policy_max_age_seconds": None,
                "reason": "disabled"
                if not self._retention_policy_enabled()
                else "not checked",
            },
            "errors": [],
        }
        if not self.enabled or self.path is None or self._lock_path is None:
            return result, [], self._build_anchor_evidence(
                anchor_exists=False,
                anchor_raw=None,
                anchor_read_error=None,
                anchor_history_exists=False,
                anchor_history_raw=None,
                anchor_history_read_error=None,
                retention_manifest_exists=False,
                retention_manifest_raw=None,
                retention_manifest_read_error=None,
            ) if collect_anchor_evidence else None

        errors: list[dict[str, Any]] = []
        entries: list[dict[str, Any]] = []
        invalid_entries = 0
        expected_seq: int | None = None
        expected_prev_hash: str | None = None
        anchor_exists = False
        anchor_raw: str | None = None
        anchor_read_error: str | None = None
        anchor_history_exists = False
        anchor_history_raw: str | None = None
        anchor_history_read_error: str | None = None
        retention_manifest_exists = False
        retention_manifest_raw: str | None = None
        retention_manifest_read_error: str | None = None
        retention_info = result["retention"]
        origin_seq = 1
        origin_prev_hash = GENESIS_HASH

        def add_error(segment: str, line_no: int, reason: str) -> None:
            nonlocal invalid_entries
            invalid_entries += 1
            if len(errors) < MAX_VERIFY_ERRORS:
                errors.append({"segment": segment, "line": line_no, "reason": reason})

        try:
            with self._lock:
                with _interprocess_lock(self._lock_path):
                    if self.retention_manifest_path is not None:
                        try:
                            retention_manifest_exists = self.retention_manifest_path.exists()
                            if retention_manifest_exists:
                                retention_manifest_raw = self.retention_manifest_path.read_text(
                                    encoding="utf-8", errors="replace"
                                )
                        except OSError:
                            retention_manifest_read_error = "read failed"
                        retention_info = self._evaluate_retention_manifest(
                            exists=retention_manifest_exists,
                            raw=retention_manifest_raw,
                            read_error=retention_manifest_read_error,
                        )
                        retention_info = self._apply_retention_manifest_size_check(
                            retention_info
                        )
                    else:
                        retention_info = self._evaluate_retention_manifest(
                            exists=False, raw=None, read_error=None
                        )
                    result["retention"] = retention_info
                    if retention_info.get("valid") is False:
                        add_error(
                            self.path.name,
                            0,
                            f"retention manifest invalid: {retention_info.get('reason') or 'unknown error'}",
                        )
                    if retention_manifest_exists and retention_info.get("valid") is True:
                        origin_seq = int(retention_info["retained_from_seq"])
                        origin_prev_hash = str(retention_info["retained_from_prev_hash"])
                        file_paths = []
                        for name in retention_info.get("active_segments") or []:
                            segment_path = self.path.with_name(str(name))
                            if segment_path.exists():
                                file_paths.append(segment_path)
                            else:
                                add_error(str(name), 0, "retention active segment missing")
                        if self.path.exists():
                            file_paths.append(self.path)
                    else:
                        file_paths = [p for p in (*self._segment_paths(), self.path) if p.exists()]
                    result["segment_count"] = len(file_paths)
                    for path in file_paths:
                        segment_name = path.name
                        segment_stats = {
                            "name": segment_name,
                            "lines": 0,
                            "chained_entries": 0,
                            "legacy_entries": 0,
                            "invalid_entries": 0,
                        }
                        if collect_entries:
                            segment_stats["size"] = 0
                            segment_stats["sha256"] = None
                        invalid_before = invalid_entries
                        hasher = hashlib.sha256() if collect_entries else None
                        segment_size = 0
                        with path.open("rb") as handle:
                            for line_no, raw_bytes in enumerate(handle, start=1):
                                if hasher is not None:
                                    hasher.update(raw_bytes)
                                    segment_size += len(raw_bytes)
                                line = raw_bytes.decode("utf-8", errors="replace").strip()
                                if not line:
                                    continue
                                result["checked_lines"] += 1
                                segment_stats["lines"] += 1
                                try:
                                    entry = json.loads(line)
                                except json.JSONDecodeError:
                                    add_error(segment_name, line_no, "invalid JSON")
                                    continue
                                if not isinstance(entry, dict):
                                    add_error(segment_name, line_no, "entry is not a JSON object")
                                    continue
                                if collect_entries:
                                    entries.append(entry)
                                if entry_callback is not None:
                                    entry_callback(entry)

                                chain_keys = {"seq", "prev_hash", "entry_hash"}
                                present = chain_keys.intersection(entry.keys())
                                if not present:
                                    result["legacy_entries"] += 1
                                    segment_stats["legacy_entries"] += 1
                                    continue
                                if len(present) != len(chain_keys):
                                    add_error(segment_name, line_no, "incomplete chain fields")
                                    continue

                                seq = entry.get("seq")
                                prev_hash = entry.get("prev_hash")
                                entry_hash = entry.get("entry_hash")
                                meta_valid = True
                                if not _is_seq(seq):
                                    add_error(segment_name, line_no, "invalid seq")
                                    meta_valid = False
                                if not _is_hex64(prev_hash):
                                    add_error(segment_name, line_no, "invalid prev_hash")
                                    meta_valid = False
                                if not _is_hex64(entry_hash):
                                    add_error(segment_name, line_no, "invalid entry_hash")
                                    meta_valid = False
                                if not meta_valid:
                                    continue

                                expected_hash = _compute_entry_hash(entry, self.hmac_key)
                                if not hmac.compare_digest(expected_hash, str(entry_hash)):
                                    add_error(segment_name, line_no, "entry_hash mismatch")

                                if expected_seq is None:
                                    if seq != origin_seq:
                                        if origin_seq == 1:
                                            add_error(segment_name, line_no, "chain does not start at seq 1")
                                        else:
                                            add_error(
                                                segment_name,
                                                line_no,
                                                f"chain does not start at retained seq {origin_seq}",
                                            )
                                    if prev_hash != origin_prev_hash:
                                        if origin_seq == 1:
                                            add_error(segment_name, line_no, "genesis prev_hash mismatch")
                                        else:
                                            add_error(segment_name, line_no, "retention baseline prev_hash mismatch")
                                else:
                                    if seq != expected_seq:
                                        add_error(
                                            segment_name,
                                            line_no,
                                            f"seq gap: expected {expected_seq}, got {seq}",
                                        )
                                    if prev_hash != expected_prev_hash:
                                        add_error(segment_name, line_no, "prev_hash mismatch")

                                result["chained_entries"] += 1
                                segment_stats["chained_entries"] += 1
                                if result["first_seq"] is None:
                                    result["first_seq"] = seq
                                result["last_seq"] = seq
                                result["head_hash"] = entry_hash
                                expected_seq = int(seq) + 1
                                expected_prev_hash = str(entry_hash)
                        if hasher is not None:
                            segment_stats["size"] = segment_size
                            segment_stats["sha256"] = hasher.hexdigest()
                        segment_stats["invalid_entries"] = invalid_entries - invalid_before
                        result["segments"].append(segment_stats)
                    if self.anchor_path is not None:
                        try:
                            anchor_exists = self.anchor_path.exists()
                            if anchor_exists:
                                anchor_raw = self.anchor_path.read_text(encoding="utf-8", errors="replace")
                        except OSError as exc:
                            anchor_read_error = str(exc)
                    if self.anchor_history_path is not None:
                        try:
                            anchor_history_exists = self.anchor_history_path.exists()
                            if anchor_history_exists:
                                anchor_history_raw = self.anchor_history_path.read_text(
                                    encoding="utf-8", errors="replace"
                                )
                        except OSError as exc:
                            anchor_history_read_error = str(exc)
        except OSError as exc:
            self._set_last_error(str(exc))
            logger.warning("audit verify failed: %s", exc)
            add_error(self.path.name if self.path is not None else "", 0, "audit read failed")

        result["invalid_entries"] = invalid_entries
        result["errors"] = errors
        anchor_info = self._evaluate_anchor(
            result,
            exists=anchor_exists,
            raw=anchor_raw,
            read_error=anchor_read_error,
        )
        result["anchor"] = anchor_info
        anchor_history_info = self._evaluate_anchor_history(
            result,
            anchor_exists=anchor_exists,
            anchor_raw=anchor_raw,
            anchor_read_error=anchor_read_error,
            exists=anchor_history_exists,
            raw=anchor_history_raw,
            read_error=anchor_history_read_error,
        )
        result["anchor_history"] = anchor_history_info
        result["valid"] = (
            invalid_entries == 0
            and anchor_info["valid"] is not False
            and anchor_history_info["valid"] is not False
            and retention_info.get("valid") is not False
        )
        anchor_evidence = (
            self._build_anchor_evidence(
                anchor_exists=anchor_exists,
                anchor_raw=anchor_raw,
                anchor_read_error=anchor_read_error,
                anchor_history_exists=anchor_history_exists,
                anchor_history_raw=anchor_history_raw,
                anchor_history_read_error=anchor_history_read_error,
                retention_manifest_exists=retention_manifest_exists,
                retention_manifest_raw=retention_manifest_raw,
                retention_manifest_read_error=retention_manifest_read_error,
            )
            if collect_anchor_evidence
            else None
        )
        return result, entries, anchor_evidence

    def _build_anchor_evidence(
        self,
        *,
        anchor_exists: bool,
        anchor_raw: str | None,
        anchor_read_error: str | None,
        anchor_history_exists: bool,
        anchor_history_raw: str | None,
        anchor_history_read_error: str | None,
        retention_manifest_exists: bool = False,
        retention_manifest_raw: str | None = None,
        retention_manifest_read_error: str | None = None,
    ) -> dict[str, Any]:
        """构造离线证据包中的锚点/锚点历史原始证据（只含公开信息，不含密钥）。"""
        parsed_anchor: dict[str, Any] | None = None
        if anchor_exists and anchor_raw is not None:
            try:
                loaded_anchor = json.loads(anchor_raw)
            except json.JSONDecodeError:
                loaded_anchor = None
            if isinstance(loaded_anchor, dict):
                parsed_anchor = loaded_anchor
        parsed_history: list[dict[str, Any]] | None = None
        history_parse_error: str | None = None
        if anchor_history_exists and anchor_history_raw is not None:
            rows: list[dict[str, Any]] = []
            for line_no, raw_line in enumerate(anchor_history_raw.splitlines(), start=1):
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    history_parse_error = f"anchor history invalid JSON at line {line_no}"
                    break
                if not isinstance(row, dict):
                    history_parse_error = f"anchor history malformed at line {line_no}"
                    break
                rows.append(row)
            if history_parse_error is None:
                parsed_history = rows
        parsed_retention_manifest: dict[str, Any] | None = None
        retention_parse_error: str | None = None
        if retention_manifest_exists and retention_manifest_raw is not None:
            try:
                loaded_retention = json.loads(retention_manifest_raw)
            except json.JSONDecodeError:
                retention_parse_error = "retention manifest invalid JSON"
            else:
                if isinstance(loaded_retention, dict):
                    parsed_retention_manifest = loaded_retention
                else:
                    retention_parse_error = "retention manifest malformed"
        return {
            "anchor_configured": self.anchor_path is not None,
            "anchor_exists": anchor_exists,
            "anchor": parsed_anchor,
            "anchor_read_error": anchor_read_error is not None,
            "history_configured": self.anchor_history_path is not None,
            "history_exists": anchor_history_exists,
            "history": parsed_history,
            "history_parse_error": history_parse_error,
            "history_read_error": anchor_history_read_error is not None,
            "retention_manifest_configured": bool(
                self._retention_policy_enabled()
                or retention_manifest_exists
            ),
            "retention_manifest_exists": retention_manifest_exists,
            "retention_manifest": parsed_retention_manifest,
            "retention_manifest_parse_error": retention_parse_error,
            "retention_manifest_read_error": retention_manifest_read_error is not None,
        }

    def verify(self) -> dict[str, Any]:
        """校验全部归档段与当前文件的哈希链完整性，返回可机器读取的校验报告。"""
        result, _, _ = self._verify_impl(collect_entries=False)
        return result

    def run_startup_verification(self) -> dict[str, Any] | None:
        """启动期全量校验审计链、锚点与锚点历史；配置开启时失败抛出异常阻止服务启动。

        未启用（``AUDIT_VERIFY_ON_START=0``）或未配置审计文件时跳过并返回 None，
        不改变旧部署与开发默认行为。校验结果摘要保留在 ``status()`` 中供探针/排障查看。
        """
        if not self.verify_on_start:
            return None
        if not self.enabled or self.path is None:
            return None
        report = self.verify()
        valid = bool(report.get("valid", False))
        errors = report.get("errors") or []
        reasons: list[str] = []
        for item in errors[:3]:
            if isinstance(item, dict):
                reasons.append(
                    f"{item.get('segment', '')}:{item.get('line', 0)} {item.get('reason', '')}".strip()
                )
        anchor = report.get("anchor") or {}
        if isinstance(anchor, dict) and anchor.get("valid") is False:
            reasons.append(f"anchor: {anchor.get('reason') or 'invalid'}")
        anchor_history = report.get("anchor_history") or {}
        if isinstance(anchor_history, dict) and anchor_history.get("valid") is False:
            reasons.append(
                f"anchor_history: {anchor_history.get('reason') or 'invalid'}"
            )
        retention = report.get("retention") or {}
        if isinstance(retention, dict) and retention.get("valid") is False:
            reasons.append(f"retention: {retention.get('reason') or 'invalid'}")
        if not valid and not reasons:
            reasons.append("audit verification reported invalid")
        detail = "; ".join(reasons)
        if len(errors) > 3 and valid is False:
            detail += f"; ... {len(errors) - 3} more error(s)"
        message = (
            f"audit startup verification failed: {detail} "
            f"(invalid_entries={int(report.get('invalid_entries', 0) or 0)}, "
            f"checked_lines={int(report.get('checked_lines', 0) or 0)})"
        )
        with self._stats_lock:
            self.startup_verify_performed = True
            self.startup_verify_valid = valid
            self.startup_verify_checked_at = report.get("checked_at")
            self.startup_verify_checked_lines = int(report.get("checked_lines", 0) or 0)
            self.startup_verify_segments = int(report.get("segment_count", 0) or 0)
            self.startup_verify_first_seq = report.get("first_seq")
            self.startup_verify_last_seq = report.get("last_seq")
            self.startup_verify_error = None if valid else message
        if not valid:
            logger.error(
                "audit startup verification failed; refusing to start: %s", message
            )
            raise AuditStartupVerificationError(message)
        logger.info(
            "audit startup verification passed: checked_lines=%d segments=%d "
            "first_seq=%s last_seq=%s",
            self.startup_verify_checked_lines,
            self.startup_verify_segments,
            self.startup_verify_first_seq,
            self.startup_verify_last_seq,
        )
        return report

    def run_startup_storage_check(self) -> int | None:
        """启动期检查审计目录所在文件系统剩余空间，低于保留阈值则拒绝启动。

        关闭（``min_free_bytes == 0``）、未启用审计或未配置路径时跳过并返回 None。
        检查结果快照保留在 ``status()`` 中，便于探针与排障查看。
        """
        if self.path is None or not self.enabled or self.min_free_bytes <= 0:
            return None
        try:
            disk_free_bytes = int(shutil.disk_usage(self.path.parent).free)
        except OSError as exc:
            message = "audit storage check failed: unable to determine free disk space"
            with self._stats_lock:
                self.startup_disk_checked = True
                self.startup_disk_free_bytes = None
                self.startup_disk_low = True
            logger.error("%s (%s)", message, type(exc).__name__)
            raise AuditStorageSpaceError(message) from exc
        disk_low = disk_free_bytes < self.min_free_bytes
        with self._stats_lock:
            self.startup_disk_checked = True
            self.startup_disk_free_bytes = disk_free_bytes
            self.startup_disk_low = disk_low
        if disk_low:
            message = (
                f"audit storage free bytes {disk_free_bytes} below minimum "
                f"reserve {self.min_free_bytes}"
            )
            logger.error("audit storage check failed; refusing to start: %s", message)
            raise AuditStorageSpaceError(message)
        logger.info(
            "audit storage check passed: free_bytes=%d min_free_bytes=%d fsync_enabled=%s "
            "dir_fsync_enabled=%s",
            disk_free_bytes,
            self.min_free_bytes,
            self.fsync,
            self.dir_fsync_enabled,
        )
        return disk_free_bytes

    def run_startup_retention(self) -> dict[str, Any] | None:
        """启动期按当前保留策略即时收敛归档段与保留清单，并记录本次启动统计。

        未配置审计路径或未启用审计时跳过并返回 None。保留配置本身有误时仅记录
        ``startup_retention_error`` 并由生产配置校验拒绝启动；对账/裁剪失败则抛出
        ``AuditRetentionError`` 阻止在无法收敛的保留状态上继续服务。
        """
        if self.path is None or not self.enabled or self._lock_path is None:
            return None
        if self.retention_error:
            with self._stats_lock:
                self.startup_retention_checked = True
                self.startup_retention_checked_at = utc_now()
                self.startup_retention_pruned_segments = 0
                self.startup_retention_pruned_bytes = 0
                self.startup_retention_manifest_updated = False
                self.startup_retention_error = self.retention_error
            return None
        with self._stats_lock:
            before_segments = self.retention_pruned_segments
            before_bytes = self.retention_pruned_bytes
        manifest_before: tuple[int, int, int] | None = None
        if self.retention_manifest_path is not None:
            try:
                st = self.retention_manifest_path.stat()
                manifest_before = (
                    st.st_mtime_ns,
                    st.st_size,
                    getattr(st, "st_ino", 0),
                )
            except OSError:
                manifest_before = None
        manifest_updated = False
        try:
            with self._crypto_lock:
                with self._lock:
                    with _interprocess_lock(self._lock_path):
                        manifest_updated = self._reconcile_retention_locked()
        except Exception as exc:
            message = str(exc)
            manifest_after: tuple[int, int, int] | None = None
            if self.retention_manifest_path is not None:
                try:
                    st = self.retention_manifest_path.stat()
                    manifest_after = (
                        st.st_mtime_ns,
                        st.st_size,
                        getattr(st, "st_ino", 0),
                    )
                except OSError:
                    manifest_after = None
            if manifest_after != manifest_before:
                manifest_updated = True
            with self._stats_lock:
                self.startup_retention_checked = True
                self.startup_retention_checked_at = utc_now()
                self.startup_retention_pruned_segments = (
                    self.retention_pruned_segments - before_segments
                )
                self.startup_retention_pruned_bytes = (
                    self.retention_pruned_bytes - before_bytes
                )
                self.startup_retention_manifest_updated = manifest_updated
                self.startup_retention_error = message
            logger.error("audit startup retention failed; refusing to start: %s", message)
            raise AuditRetentionError(message) from exc
        with self._stats_lock:
            pruned_segments = self.retention_pruned_segments - before_segments
            pruned_bytes = self.retention_pruned_bytes - before_bytes
            checked_at = utc_now()
            self.startup_retention_checked = True
            self.startup_retention_checked_at = checked_at
            self.startup_retention_pruned_segments = pruned_segments
            self.startup_retention_pruned_bytes = pruned_bytes
            self.startup_retention_manifest_updated = manifest_updated
            self.startup_retention_error = None
        status_snapshot = self.status()
        snapshot = {
            "checked_at": checked_at,
            "pruned_segments": pruned_segments,
            "pruned_bytes": pruned_bytes,
            "manifest_updated": manifest_updated,
            "over_age": status_snapshot.get("retention_over_age", False),
            "over_budget": status_snapshot.get("retention_over_budget", False),
        }
        logger.info(
            "audit startup retention checked: pruned_segments=%d pruned_bytes=%d "
            "manifest_updated=%s over_age=%s over_budget=%s",
            pruned_segments,
            pruned_bytes,
            manifest_updated,
            snapshot["over_age"],
            snapshot["over_budget"],
        )
        return snapshot

    def _build_bundle_manifest(
        self, report: dict[str, Any], generated_at: str, generated_by: str
    ) -> dict[str, Any]:
        """按统一结构组装并签名证据包 manifest（全量与流式导出共用）。"""
        manifest: dict[str, Any] = {
            "version": 1,
            "generated_at": generated_at,
            "generated_by": generated_by,
            "enabled": report["enabled"],
            "algorithm": report["algorithm"],
            "first_seq": report["first_seq"],
            "last_seq": report["last_seq"],
            "head_hash": report["head_hash"],
            "checked_lines": report["checked_lines"],
            "chained_entries": report["chained_entries"],
            "legacy_entries": report["legacy_entries"],
            "invalid_entries": report["invalid_entries"],
            "segment_count": report["segment_count"],
            "segments": report["segments"],
            "anchor": report["anchor"],
            "anchor_history": report["anchor_history"],
            "retention": report.get("retention"),
        }
        if self.signing_key is not None:
            manifest["signature_algorithm"] = "ed25519"
            manifest["key_id"] = self.signing_key_id
            manifest["public_key"] = self.public_key_b64
            manifest["signature"] = _compute_ed25519_signature(manifest, self.signing_key)
        elif self.signing_requested:
            manifest["signature_algorithm"] = "ed25519"
            manifest["signature"] = None
        elif self.hmac_key:
            manifest["signature"] = _compute_manifest_signature(manifest, self.hmac_key)
        else:
            manifest["signature"] = None
        return manifest

    def export_bundle(self, generated_by: str = "anonymous") -> dict[str, Any]:
        """导出完整审计证据包：已解析条目 + 锚点原始证据 + 带签名的 manifest（与校验同一把读锁）。"""
        report, entries, anchor_evidence = self._verify_impl(
            collect_entries=True, collect_anchor_evidence=True
        )
        generated_at = utc_now()
        manifest = self._build_bundle_manifest(report, generated_at, generated_by)
        return {
            "bundle_version": 1,
            "generated_at": generated_at,
            "generated_by": generated_by,
            "manifest": manifest,
            "anchor_evidence": anchor_evidence,
            "entries": entries,
        }

    def spool_export_stream(
        self, file_path: str | os.PathLike[str], generated_by: str = "anonymous"
    ) -> dict[str, Any]:
        """把审计证据包流式写入本地临时文件（NDJSON），内存不随条目总量增长。

        行顺序固定：header → 逐条 entry → manifest → anchor_evidence → end。
        全部写入在同一把读锁内完成，保证 manifest 与逐条 entry 一致；写失败抛出
        AuditExportStreamError，调用方负责清理临时文件。
        """
        generated_at = utc_now()
        out_path = Path(file_path)
        entries_written = 0
        manifest: dict[str, Any] = {}

        try:
            with out_path.open("wb") as handle:
                def write_record(payload: dict[str, Any]) -> None:
                    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode(
                        "utf-8"
                    )
                    try:
                        handle.write(raw + b"\n")
                    except OSError as exc:
                        raise AuditExportStreamError(
                            f"failed to write export stream: {exc}"
                        ) from exc

                def on_entry(entry: dict[str, Any]) -> None:
                    nonlocal entries_written
                    write_record({"type": "entry", "entry": entry})
                    entries_written += 1

                write_record(
                    {
                        "type": "header",
                        "stream_version": 1,
                        "generated_at": generated_at,
                        "generated_by": generated_by,
                        "algorithm": self.algorithm,
                    }
                )
                report, _, anchor_evidence = self._verify_impl(
                    collect_entries=False,
                    collect_anchor_evidence=True,
                    entry_callback=on_entry,
                )
                manifest = self._build_bundle_manifest(report, generated_at, generated_by)
                write_record({"type": "manifest", "manifest": manifest})
                write_record({"type": "anchor_evidence", "anchor_evidence": anchor_evidence})
                write_record(
                    {"type": "end", "complete": True, "entry_count": entries_written}
                )
                handle.flush()
        except AuditExportStreamError:
            raise
        except OSError as exc:
            raise AuditExportStreamError(f"failed to write export stream: {exc}") from exc
        return {
            "stream_version": 1,
            "generated_at": generated_at,
            "generated_by": generated_by,
            "entry_count": entries_written,
            "size_bytes": out_path.stat().st_size,
            "manifest": manifest,
        }

    def export_checkpoint(self, generated_by: str = "anonymous") -> dict[str, Any]:
        """导出紧凑的审计链头检查点（与校验同一把读锁），供外部留存后离线防完整回滚。"""
        report, _, _ = self._verify_impl(
            collect_entries=False, collect_anchor_evidence=False
        )
        checkpoint: dict[str, Any] = {
            "checkpoint_version": 1,
            "generated_at": utc_now(),
            "generated_by": generated_by,
            "enabled": report["enabled"],
            "algorithm": report["algorithm"],
            "first_seq": report["first_seq"],
            "last_seq": report["last_seq"],
            "head_hash": report["head_hash"],
            "checked_lines": report["checked_lines"],
            "chained_entries": report["chained_entries"],
            "legacy_entries": report["legacy_entries"],
            "invalid_entries": report["invalid_entries"],
            "segment_count": report["segment_count"],
            "anchor": report["anchor"],
            "anchor_history": report["anchor_history"],
            "retention": report.get("retention"),
        }
        if self.signing_key is not None:
            checkpoint["signature_algorithm"] = "ed25519"
            checkpoint["key_id"] = self.signing_key_id
            checkpoint["public_key"] = self.public_key_b64
            checkpoint["signature"] = _compute_ed25519_signature(checkpoint, self.signing_key)
        elif self.signing_requested:
            checkpoint["signature_algorithm"] = "ed25519"
            checkpoint["signature"] = None
        elif self.hmac_key:
            checkpoint["signature_algorithm"] = "hmac-sha256"
            checkpoint["signature"] = _compute_manifest_signature(checkpoint, self.hmac_key)
        else:
            checkpoint["signature_algorithm"] = "none"
            checkpoint["signature"] = None
        return checkpoint

    def summary(
        self,
        *,
        hours: int = 24,
        tenant: str | None = None,
        max_entries: int = 100_000,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            "enabled": self.enabled,
            "hours": hours,
            "scope": tenant or "all",
            "total": 0,
            "by_risk_level": {},
            "by_status_code": {},
            "by_endpoint": {},
            "by_tenant": {},
            "avg_latency_ms": None,
            "latest_ts": None,
        }
        if not self.enabled or self.path is None or self._lock_path is None:
            return result

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        risks: Counter[str] = Counter()
        statuses: Counter[str] = Counter()
        endpoints: Counter[str] = Counter()
        tenants: Counter[str] = Counter()
        latencies: list[float] = []
        latest_ts: str | None = None
        total = 0

        try:
            with self._lock:
                with _interprocess_lock(self._lock_path):
                    lines: deque[str] = deque(maxlen=max_entries)
                    for path in (*self._read_segment_paths_locked(), self.path):
                        if not path.exists():
                            continue
                        with path.open("r", encoding="utf-8", errors="replace") as handle:
                            for line in handle:
                                lines.append(line)
        except OSError as exc:
            self._set_last_error(str(exc))
            logger.warning("audit summary read failed: %s", exc)
            return result

        for line in lines:
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(entry, dict):
                continue
            raw_ts = entry.get("ts")
            try:
                observed_at = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                if observed_at.tzinfo is None:
                    observed_at = observed_at.replace(tzinfo=timezone.utc)
            except (TypeError, ValueError):
                continue
            if observed_at < cutoff:
                continue
            if tenant is not None and entry.get("tenant") != tenant:
                continue

            total += 1
            risks[str(entry.get("risk_level") or "unknown")] += 1
            statuses[str(entry.get("status", 0))] += 1
            endpoints[str(entry.get("endpoint") or "unknown")] += 1
            tenants[str(entry.get("tenant") or "unknown")] += 1
            latency = entry.get("latency_ms")
            if isinstance(latency, (int, float)):
                latencies.append(float(latency))
            ts_text = str(raw_ts)
            if latest_ts is None or ts_text > latest_ts:
                latest_ts = ts_text

        result.update(
            {
                "total": total,
                "by_risk_level": dict(risks),
                "by_status_code": dict(statuses),
                "by_endpoint": dict(endpoints),
                "by_tenant": dict(tenants),
                "avg_latency_ms": round(sum(latencies) / len(latencies), 3) if latencies else None,
                "latest_ts": latest_ts,
            }
        )
        return result

    def query(
        self,
        *,
        hours: int = 24,
        tenant: str | None = None,
        endpoint: str | None = None,
        risk_level: str | None = None,
        status: int | None = None,
        request_id: str | None = None,
        offset: int = 0,
        limit: int = 50,
    ) -> dict[str, Any]:
        """按条件分页检索审计明细（最新在前），跨所有归档段与当前文件。"""
        offset = max(0, offset)
        limit = max(1, min(limit, 200))
        result: dict[str, Any] = {
            "enabled": self.enabled,
            "hours": hours,
            "scope": tenant or "all",
            "total": 0,
            "offset": offset,
            "limit": limit,
            "returned": 0,
            "has_more": False,
            "items": [],
        }
        if not self.enabled or self.path is None or self._lock_path is None:
            return result

        cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
        newest_window: deque[dict[str, Any]] = deque(maxlen=offset + limit)
        total = 0

        try:
            with self._lock:
                with _interprocess_lock(self._lock_path):
                    for path in (*self._read_segment_paths_locked(), self.path):
                        if not path.exists():
                            continue
                        with path.open("r", encoding="utf-8", errors="replace") as handle:
                            for line in handle:
                                try:
                                    entry = json.loads(line)
                                except json.JSONDecodeError:
                                    continue
                                if not isinstance(entry, dict):
                                    continue
                                raw_ts = entry.get("ts")
                                try:
                                    observed_at = datetime.fromisoformat(str(raw_ts).replace("Z", "+00:00"))
                                    if observed_at.tzinfo is None:
                                        observed_at = observed_at.replace(tzinfo=timezone.utc)
                                except (TypeError, ValueError):
                                    continue
                                if observed_at < cutoff:
                                    continue
                                if tenant is not None and entry.get("tenant") != tenant:
                                    continue
                                if endpoint is not None and entry.get("endpoint") != endpoint:
                                    continue
                                if risk_level is not None and entry.get("risk_level") != risk_level:
                                    continue
                                if status is not None and entry.get("status") != status:
                                    continue
                                if request_id is not None and entry.get("request_id") != request_id:
                                    continue
                                total += 1
                                newest_window.append(entry)
        except OSError as exc:
            self._set_last_error(str(exc))
            logger.warning("audit query read failed: %s", exc)
            return result

        items = list(reversed(newest_window))[offset : offset + limit]
        result.update(
            {
                "total": total,
                "returned": len(items),
                "has_more": offset + len(items) < total,
                "items": items,
            }
        )
        return result