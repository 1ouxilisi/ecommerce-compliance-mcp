"""多租户 API Key 解析、文件热重载与常量时间校验。"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger("ecommerce_compliance")

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_EXPIRES_AT_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$"
)


class AuthStoreError(RuntimeError):
    """API Key 存储不可用：认证必须失败关闭，避免继续接受已撤销或未知密钥。"""


@dataclass(frozen=True)
class ApiKeyEntry:
    key: str
    tenant: str
    role: str = "tenant"
    rate_limit: int | None = None
    expires_at: str | None = None

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.key.encode("utf-8")).hexdigest()[:8]

    @property
    def expires_at_epoch(self) -> float | None:
        if not self.expires_at:
            return None
        return datetime.fromisoformat(self.expires_at.replace("Z", "+00:00")).timestamp()


def _parse_expires_at(value: Any, label: str) -> str | None:
    """校验可选 expires_at：必须为带 UTC 时区的 ISO-8601 时间戳。"""
    if value is None:
        return None
    if not isinstance(value, str) or not _EXPIRES_AT_RE.fullmatch(value.strip()):
        raise ValueError(
            f"{label} must be a UTC ISO-8601 timestamp such as 2027-01-01T00:00:00Z"
        )
    text = value.strip()
    try:
        datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(
            f"{label} must be a UTC ISO-8601 timestamp such as 2027-01-01T00:00:00Z"
        ) from exc
    return text


def _utc_now_epoch(now: datetime | None) -> float:
    if now is None:
        return datetime.now(timezone.utc).timestamp()
    if now.tzinfo is None:
        now = now.replace(tzinfo=timezone.utc)
    return now.astimezone(timezone.utc).timestamp()


def _is_expired(entry: ApiKeyEntry, now_epoch: float) -> bool:
    expires = entry.expires_at_epoch
    return expires is not None and now_epoch >= expires


class _KeyFileError(Exception):
    def __init__(self, message: str, signature: tuple[int, ...] | None) -> None:
        super().__init__(message)
        self.message = message
        self.signature = signature


def _file_signature(stat_result: os.stat_result) -> tuple[int, ...]:
    """文件快照指纹：inode/设备/修改时间/状态变更时间/大小任一变化即触发重读。"""
    return (
        int(stat_result.st_dev),
        int(stat_result.st_ino),
        int(stat_result.st_mtime_ns),
        int(stat_result.st_ctime_ns),
        int(stat_result.st_size),
    )


def _parse_entries(raw: str, label: str) -> tuple[ApiKeyEntry, ...]:
    if not raw.strip():
        raise ValueError(f"{label} must be valid JSON")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{label} must be valid JSON") from exc
    if not isinstance(data, list):
        raise ValueError(f"{label} must be a JSON array")
    entries: list[ApiKeyEntry] = []
    seen_keys: set[str] = set()
    tenant_policies: dict[str, tuple[str, int | None]] = {}
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise ValueError(f"{label}[{index}] must be an object")
        key = str(item.get("key") or "").strip()
        if not key:
            raise ValueError(f"{label}[{index}].key is required")
        if key in seen_keys:
            raise ValueError(f"{label}[{index}].key is duplicated")
        tenant = str(item.get("tenant") or "").strip()
        if not tenant:
            tenant = f"key-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}"
        if not _TENANT_RE.fullmatch(tenant):
            raise ValueError(f"{label}[{index}].tenant must match {_TENANT_RE.pattern}")
        role = str(item.get("role") or "tenant").strip().lower()
        if role not in ("tenant", "admin"):
            raise ValueError(f"{label}[{index}].role must be 'tenant' or 'admin'")
        rate_limit = item.get("rate_limit")
        if rate_limit is not None:
            if (
                isinstance(rate_limit, bool)
                or not isinstance(rate_limit, int)
                or rate_limit < 0
            ):
                raise ValueError(
                    f"{label}[{index}].rate_limit must be a non-negative integer"
                )
        expires_at = _parse_expires_at(
            item.get("expires_at"), f"{label}[{index}].expires_at"
        )
        policy = (role, rate_limit)
        if tenant in tenant_policies and tenant_policies[tenant] != policy:
            raise ValueError(
                f"{label}[{index}].tenant is duplicated with conflicting role or rate_limit"
            )
        entries.append(
            ApiKeyEntry(
                key=key,
                tenant=tenant,
                role=role,
                rate_limit=rate_limit,
                expires_at=expires_at,
            )
        )
        seen_keys.add(key)
        tenant_policies[tenant] = policy
    return tuple(entries)


def _read_key_file(
    path: Path,
) -> tuple[tuple[ApiKeyEntry, ...], str, tuple[int, ...]]:
    """读取并校验密钥文件快照；避免读到替换中的半成品或错配 stat。"""
    last_signature: tuple[int, ...] | None = None
    for _ in range(3):
        try:
            stat_before = path.stat()
        except OSError as exc:
            raise _KeyFileError("API_KEYS_FILE is not readable", None) from exc
        signature_before = _file_signature(stat_before)
        try:
            raw_bytes = path.read_bytes()
            stat_after = path.stat()
        except OSError as exc:
            raise _KeyFileError("API_KEYS_FILE is not readable", signature_before) from exc
        signature_after = _file_signature(stat_after)
        if signature_before != signature_after:
            last_signature = signature_after
            continue
        try:
            raw_text = raw_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise _KeyFileError(
                "API_KEYS_FILE must be valid UTF-8 JSON", signature_after
            ) from exc
        try:
            entries = _parse_entries(raw_text, "API_KEYS_FILE")
        except ValueError as exc:
            raise _KeyFileError(str(exc), signature_after) from exc
        if not entries:
            raise _KeyFileError(
                "API_KEYS_FILE must contain at least one API key", signature_after
            )
        generation = hashlib.sha256(raw_bytes).hexdigest()[:12]
        return entries, generation, signature_after
    raise _KeyFileError("API_KEYS_FILE changed during read", last_signature)


class ApiKeyStore:
    """API Key 存储：支持环境变量静态配置或 API_KEYS_FILE 原子热重载。"""

    def __init__(
        self,
        entries: tuple[ApiKeyEntry, ...] | list[ApiKeyEntry] = (),
        *,
        source: str = "env",
        file_path: Path | None = None,
        generation: str | None = None,
        signature: tuple[int, ...] | None = None,
    ) -> None:
        self._entries = tuple(entries)
        self._enabled = bool(self._entries)
        if source == "env" and not self._entries:
            source = "none"
        self._source = source
        self._file_path = file_path
        self._generation = generation
        self._signature = signature
        self._healthy = True
        self._reloads = 0
        self._reload_errors = 0
        self._last_error: str | None = None
        self._lock = threading.RLock()

    @property
    def enabled(self) -> bool:
        return self._enabled

    @classmethod
    def from_env(cls) -> "ApiKeyStore":
        raw_file = (os.getenv("API_KEYS_FILE", "") or "").strip()
        if raw_file:
            path = Path(raw_file)
            try:
                entries, generation, signature = _read_key_file(path)
            except _KeyFileError as exc:
                raise ValueError(exc.message) from exc
            return cls(
                entries,
                source="file",
                file_path=path,
                generation=generation,
                signature=signature,
            )

        entries = list(_parse_entries(os.getenv("API_KEYS", ""), "API_KEYS")) if (
            os.getenv("API_KEYS", "") or ""
        ).strip() else []
        seen_keys = {entry.key for entry in entries}
        seen_tenants = {entry.tenant for entry in entries}

        legacy_key = (os.getenv("API_KEY", "") or "").strip()
        if legacy_key and legacy_key not in seen_keys and "default" not in seen_tenants:
            entries.append(
                ApiKeyEntry(key=legacy_key, tenant="default", role="admin", rate_limit=None)
            )
        return cls(entries, source="env")

    def _refresh_if_changed(self) -> None:
        if self._file_path is None:
            return
        with self._lock:
            try:
                current_signature: tuple[int, ...] | None = _file_signature(
                    self._file_path.stat()
                )
            except OSError:
                current_signature = None
            if current_signature == self._signature:
                if self._healthy:
                    return
                raise AuthStoreError(self._last_error or "API key store unavailable")
            try:
                entries, generation, signature = _read_key_file(self._file_path)
            except _KeyFileError as exc:
                self._signature = exc.signature
                self._healthy = False
                self._last_error = exc.message
                self._reload_errors += 1
                logger.error(
                    "api key store reload failed; authentication fails closed: %s",
                    exc.message,
                )
                raise AuthStoreError(exc.message) from None
            self._entries = entries
            self._enabled = bool(entries)
            self._generation = generation
            self._signature = signature
            self._healthy = True
            self._last_error = None
            self._reloads += 1
            now_epoch = _utc_now_epoch(None)
            expired = sum(1 for entry in entries if _is_expired(entry, now_epoch))
            active = len(entries) - expired
            logger.info(
                "api key store reloaded: source=file keys=%d active=%d expired=%d "
                "generation=%s reloads=%d",
                len(entries),
                active,
                expired,
                generation,
                self._reloads,
            )

    def ensure_available(self) -> None:
        """文件模式下检查并刷新快照；读取/校验失败抛出 AuthStoreError。"""
        self._refresh_if_changed()

    def authenticate(
        self, presented: str | None, *, now: datetime | None = None
    ) -> ApiKeyEntry | None:
        if self._file_path is not None:
            self._refresh_if_changed()
        if not presented:
            return None
        now_epoch = _utc_now_epoch(now)
        with self._lock:
            entries = self._entries
            if not entries:
                return None
        for entry in entries:
            if hmac.compare_digest(entry.key, presented):
                if _is_expired(entry, now_epoch):
                    return None
                return entry
        return None

    def health(self, *, now: datetime | None = None) -> dict[str, Any]:
        """返回脱敏的密钥存储健康与重载状态（不包含 key 值）。"""
        if self._file_path is not None:
            try:
                self._refresh_if_changed()
            except AuthStoreError:
                pass
        now_epoch = _utc_now_epoch(now)
        with self._lock:
            loaded_healthy = self._healthy if self._file_path is not None else True
            if loaded_healthy:
                entries = self._entries
                total = len(entries)
                expired = sum(1 for entry in entries if _is_expired(entry, now_epoch))
                active = total - expired
                healthy = active > 0 or total == 0
            else:
                total = 0
                active = 0
                expired = 0
                healthy = False
            return {
                "source": self._source,
                "configured": self._file_path is not None or bool(self._entries),
                "enabled": bool(self._entries),
                "healthy": healthy,
                "file_configured": self._file_path is not None,
                "keys": total,
                "active": active,
                "expired": expired,
                "generation": self._generation,
                "reloads": self._reloads,
                "reload_errors": self._reload_errors,
                "last_error": self._last_error,
            }