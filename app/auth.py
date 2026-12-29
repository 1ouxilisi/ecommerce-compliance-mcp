"""多租户 API Key 解析与常量时间校验。"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass

_TENANT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


@dataclass(frozen=True)
class ApiKeyEntry:
    key: str
    tenant: str
    role: str = "tenant"
    rate_limit: int | None = None

    @property
    def key_id(self) -> str:
        return hashlib.sha256(self.key.encode("utf-8")).hexdigest()[:8]


class ApiKeyStore:
    """从 API_KEYS（JSON 数组）加载多租户密钥；兼容单密钥 API_KEY。"""

    def __init__(self, entries: tuple[ApiKeyEntry, ...] | list[ApiKeyEntry] = ()) -> None:
        self._entries = tuple(entries)
        self._enabled = bool(self._entries)

    @property
    def enabled(self) -> bool:
        return self._enabled

    @classmethod
    def from_env(cls) -> "ApiKeyStore":
        entries: list[ApiKeyEntry] = []
        seen_keys: set[str] = set()
        seen_tenants: set[str] = set()
        raw = os.getenv("API_KEYS", "").strip()
        if raw:
            try:
                data = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError("API_KEYS must be valid JSON") from exc
            if not isinstance(data, list):
                raise ValueError("API_KEYS must be a JSON array")
            for index, item in enumerate(data):
                if not isinstance(item, dict):
                    raise ValueError(f"API_KEYS[{index}] must be an object")
                key = str(item.get("key") or "").strip()
                if not key:
                    raise ValueError(f"API_KEYS[{index}].key is required")
                tenant = str(item.get("tenant") or "").strip()
                if not tenant:
                    tenant = f"key-{hashlib.sha256(key.encode('utf-8')).hexdigest()[:8]}"
                if not _TENANT_RE.fullmatch(tenant):
                    raise ValueError(
                        f"API_KEYS[{index}].tenant must match {_TENANT_RE.pattern}"
                    )
                if key in seen_keys:
                    raise ValueError(f"API_KEYS[{index}].key is duplicated")
                if tenant in seen_tenants:
                    raise ValueError(f"API_KEYS[{index}].tenant is duplicated")
                role = str(item.get("role") or "tenant").strip().lower()
                if role not in ("tenant", "admin"):
                    raise ValueError(f"API_KEYS[{index}].role must be 'tenant' or 'admin'")
                rate_limit = item.get("rate_limit")
                if rate_limit is not None:
                    if isinstance(rate_limit, bool) or not isinstance(rate_limit, int) or rate_limit < 0:
                        raise ValueError(
                            f"API_KEYS[{index}].rate_limit must be a non-negative integer"
                        )
                entries.append(
                    ApiKeyEntry(key=key, tenant=tenant, role=role, rate_limit=rate_limit)
                )
                seen_keys.add(key)
                seen_tenants.add(tenant)

        legacy_key = os.getenv("API_KEY", "").strip()
        if legacy_key and legacy_key not in seen_keys and "default" not in seen_tenants:
            entries.append(
                ApiKeyEntry(key=legacy_key, tenant="default", role="admin", rate_limit=None)
            )
        return cls(entries)

    def authenticate(self, presented: str | None) -> ApiKeyEntry | None:
        if not presented or not self._enabled:
            return None
        for entry in self._entries:
            if hmac.compare_digest(entry.key, presented):
                return entry
        return None