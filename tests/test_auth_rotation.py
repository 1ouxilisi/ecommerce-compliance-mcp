"""v0.17.0 同租户多密钥重叠轮换与密钥过期（expires_at）测试。"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import mcp_server
from app.auth import ApiKeyStore
from app.main import app
from app.runtime import production_config_errors

CHECK_URL = "/api/v1/ecommerce/compliance/check"
KEY_FILE_NAME = "api_keys.json"


@pytest.fixture(autouse=True)
def _clean_rotation_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "API_KEYS_FILE",
        "APP_ENV",
        "AUDIT_LOG_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_MAX_BYTES",
        "DOCS_ENABLED",
        "CORS_ALLOW_ORIGINS",
        "RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_BACKEND",
        "RATE_LIMIT_DB_PATH",
        "RATE_LIMIT_BUSY_TIMEOUT_MS",
        "MCP_AUTH_REQUIRED",
        "MCP_RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)
    mcp_server._reset_runtime_state()
    yield
    mcp_server._reset_runtime_state()


def _write_atomic(path: Path, payload: Any) -> None:
    text = payload if isinstance(payload, str) else json.dumps(payload)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    os.replace(tmp, path)


def _key_id(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]


def _at(
    year: int,
    month: int = 1,
    day: int = 1,
    hour: int = 0,
    minute: int = 0,
    second: int = 0,
) -> datetime:
    return datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)


def test_env_overlapping_keys_same_tenant_authenticate_and_health(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {
                    "key": "ring-old",
                    "tenant": "acme",
                    "role": "tenant",
                    "rate_limit": 5,
                    "expires_at": "2027-01-01T00:00:00Z",
                },
                {
                    "key": "ring-new",
                    "tenant": "acme",
                    "role": "tenant",
                    "rate_limit": 5,
                },
            ]
        ),
    )
    store = ApiKeyStore.from_env()
    old = store.authenticate("ring-old", now=_at(2026, 6))
    new = store.authenticate("ring-new", now=_at(2026, 6))
    assert old is not None and new is not None
    assert old.tenant == new.tenant == "acme"
    assert old.role == new.role == "tenant"
    assert old.rate_limit == new.rate_limit == 5
    assert old.expires_at == "2027-01-01T00:00:00Z"
    assert new.expires_at is None
    assert old.key_id != new.key_id

    health = store.health(now=_at(2026, 6))
    assert health["healthy"] is True
    assert health["keys"] == 2
    assert health["active"] == 2
    assert health["expired"] == 0
    assert "ring-old" not in json.dumps(health)
    assert "ring-new" not in json.dumps(health)


@pytest.mark.parametrize(
    "second",
    [
        {"key": "b", "tenant": "acme", "role": "admin", "rate_limit": 5},
        {"key": "b", "tenant": "acme", "role": "tenant", "rate_limit": 6},
        {"key": "b", "tenant": "acme", "rate_limit": 5, "role": "admin"},
    ],
)
def test_env_rejects_conflicting_duplicate_tenant_policy(
    monkeypatch: pytest.MonkeyPatch, second: dict[str, Any]
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "a", "tenant": "acme", "role": "tenant", "rate_limit": 5},
                second,
            ]
        ),
    )
    with pytest.raises(
        ValueError,
        match=r"API_KEYS\[1\]\.tenant is duplicated with conflicting role or rate_limit",
    ):
        ApiKeyStore.from_env()


@pytest.mark.parametrize(
    "expires_at",
    [
        "2027-01-01",
        "2027-01-01T00:00:00+08:00",
        "2027-01-01T00:00:00",
        "2027-02-30T00:00:00Z",
        "",
        123,
        True,
    ],
)
def test_expires_at_validation_errors(
    monkeypatch: pytest.MonkeyPatch, expires_at: Any
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [{"key": "a", "tenant": "acme", "expires_at": expires_at}]
        ),
    )
    with pytest.raises(
        ValueError,
        match=r"API_KEYS\[0\]\.expires_at must be a UTC ISO-8601 timestamp",
    ):
        ApiKeyStore.from_env()


@pytest.mark.parametrize(
    "expires_at",
    [
        "2027-01-01T00:00:00Z",
        "2027-01-01T00:00:00+00:00",
        "2027-01-01T00:00:00.123456Z",
        "2027-01-01T00:00:00.5+00:00",
    ],
)
def test_expires_at_valid_utc_formats(
    monkeypatch: pytest.MonkeyPatch, expires_at: str
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "a", "tenant": "acme", "expires_at": expires_at}]),
    )
    store = ApiKeyStore.from_env()
    entry = store.authenticate("a", now=datetime(2026, 12, 31, 23, 59, 59, tzinfo=timezone.utc))
    assert entry is not None
    assert entry.expires_at == expires_at
    assert store.authenticate("a", now=_at(2027, 1, 1, 0, 0, 1)) is None
    health = store.health(now=_at(2027, 1, 1, 0, 0, 1))
    assert health["active"] == 0
    assert health["expired"] == 1
    assert health["keys"] == 1
    assert health["healthy"] is False


def test_expired_key_rejected_at_boundary_and_health_counts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "expired", "tenant": "acme", "expires_at": "2026-01-01T00:00:00Z"},
                {"key": "future", "tenant": "acme", "expires_at": "2027-01-01T00:00:00Z"},
                {"key": "forever", "tenant": "acme"},
            ]
        ),
    )
    store = ApiKeyStore.from_env()

    before = store.health(now=_at(2025, 12, 31, 23, 59, 59))
    assert (before["keys"], before["active"], before["expired"], before["healthy"]) == (3, 3, 0, True)

    at = _at(2026)
    assert store.authenticate("expired", now=at) is None
    assert store.authenticate("future", now=at) is not None
    assert store.authenticate("forever", now=at) is not None
    health = store.health(now=at)
    assert (health["keys"], health["active"], health["expired"], health["healthy"]) == (3, 2, 1, True)

    boundary = _at(2027)
    assert store.authenticate("expired", now=boundary) is None
    assert store.authenticate("future", now=boundary) is None
    assert store.authenticate("forever", now=boundary) is not None
    health = store.health(now=boundary)
    assert (health["keys"], health["active"], health["expired"], health["healthy"]) == (3, 1, 2, True)

    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "only-old", "tenant": "acme", "expires_at": "2026-01-01T00:00:00Z"}]),
    )
    expired_store = ApiKeyStore.from_env()
    assert expired_store.enabled is True
    assert expired_store.authenticate("only-old", now=_at(2027)) is None
    all_expired = expired_store.health(now=_at(2027))
    assert (all_expired["keys"], all_expired["active"], all_expired["expired"]) == (1, 0, 1)
    assert all_expired["healthy"] is False
    assert all_expired["enabled"] is True
    assert all_expired["last_error"] is None
    # 到期前同一份配置仍然健康。
    assert expired_store.health(now=_at(2025, 12, 31, 23, 59, 59))["healthy"] is True


def test_file_store_overlap_rotation_and_expiry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, [{"key": "ring-old", "tenant": "acme", "role": "tenant", "rate_limit": 10}])
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    store = ApiKeyStore.from_env()
    old_generation = store.health(now=_at(2026, 6))["generation"]

    _write_atomic(
        path,
        [
            {
                "key": "ring-old",
                "tenant": "acme",
                "role": "tenant",
                "rate_limit": 10,
                "expires_at": "2027-01-01T00:00:00Z",
            },
            {"key": "ring-new", "tenant": "acme", "role": "tenant", "rate_limit": 10},
        ],
    )
    assert store.authenticate("ring-old", now=_at(2026, 6)) is not None
    assert store.authenticate("ring-new", now=_at(2026, 6)) is not None
    overlap = store.health(now=_at(2026, 6))
    assert overlap["healthy"] is True
    assert overlap["keys"] == 2
    assert overlap["active"] == 2
    assert overlap["expired"] == 0
    assert overlap["reloads"] == 1
    assert overlap["reload_errors"] == 0
    assert overlap["generation"] != old_generation

    # 时间跨过过期边界：旧 key 立即失效，不需要再次重载文件。
    assert store.authenticate("ring-old", now=_at(2027)) is None
    assert store.authenticate("ring-new", now=_at(2027)) is not None
    after_expiry = store.health(now=_at(2027))
    assert after_expiry["healthy"] is True
    assert after_expiry["keys"] == 2
    assert after_expiry["active"] == 1
    assert after_expiry["expired"] == 1
    assert after_expiry["reloads"] == 1

    _write_atomic(path, [{"key": "ring-new", "tenant": "acme", "role": "tenant", "rate_limit": 10}])
    assert store.authenticate("ring-old", now=_at(2027)) is None
    assert store.authenticate("ring-new", now=_at(2027)) is not None
    final = store.health(now=_at(2027))
    assert final["healthy"] is True
    assert final["keys"] == 1
    assert final["active"] == 1
    assert final["expired"] == 0
    assert final["reloads"] == 2


def test_api_overlap_rotation_shared_rate_limit_and_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "10")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(
        path,
        [
            {"key": "api-ring-old", "tenant": "acme", "rate_limit": 2},
            {"key": "api-ring-new", "tenant": "acme", "rate_limit": 2},
        ],
    )
    monkeypatch.setenv("API_KEYS_FILE", str(path))

    old_headers = {"X-API-Key": "api-ring-old"}
    new_headers = {"X-API-Key": "api-ring-new"}
    body = {"text": "这款杯子 500 毫升"}
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json=body, headers=old_headers).status_code == 200
        assert client.post(CHECK_URL, json=body, headers=new_headers).status_code == 200
        limited = client.post(CHECK_URL, json=body, headers=old_headers)
        assert limited.status_code == 429
        assert limited.json()["code"] == 1003
        health = client.get("/healthz").json()
        assert health["status"] == "ok"
        assert health["auth"]["keys"] == 2
        assert health["auth"]["active"] == 2
        assert health["auth"]["expired"] == 0
        assert health["auth"]["healthy"] is True

    entries = [
        json.loads(line)
        for line in audit_path.read_text(encoding="utf-8").splitlines()
    ]
    assert len(entries) == 2
    assert [entry["key_id"] for entry in entries] == [
        _key_id("api-ring-old"),
        _key_id("api-ring-new"),
    ]
    assert {entry["tenant"] for entry in entries} == {"acme"}


def test_api_expired_key_rejected_metrics_and_all_expired_degrades(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(
        path,
        [
            {
                "key": "api-expired-admin",
                "tenant": "acme",
                "role": "admin",
                "rate_limit": 0,
                "expires_at": "2020-01-01T00:00:00Z",
            },
            {
                "key": "api-active-admin",
                "tenant": "acme",
                "role": "admin",
                "rate_limit": 0,
                "expires_at": "2099-01-01T00:00:00Z",
            },
        ],
    )
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    body = {"text": "这款杯子 500 毫升"}

    with TestClient(app) as client:
        expired_resp = client.post(
            CHECK_URL,
            json=body,
            headers={"X-API-Key": "api-expired-admin"},
        )
        assert expired_resp.status_code == 401
        assert expired_resp.json()["code"] == 1004
        assert "api-expired-admin" not in expired_resp.text

        active_headers = {"X-API-Key": "api-active-admin"}
        assert client.post(CHECK_URL, json=body, headers=active_headers).status_code == 200
        health = client.get("/healthz").json()
        assert health["status"] == "ok"
        assert health["auth"]["healthy"] is True
        assert health["auth"]["keys"] == 2
        assert health["auth"]["active"] == 1
        assert health["auth"]["expired"] == 1
        assert client.get("/readyz").json()["checks"]["auth"] == "ok"

        metrics = client.get("/metrics", headers=active_headers).text
        assert "ecommerce_compliance_auth_healthy 1" in metrics
        assert "ecommerce_compliance_auth_keys 2" in metrics
        assert "ecommerce_compliance_auth_active_keys 1" in metrics
        assert "ecommerce_compliance_auth_expired_keys 1" in metrics

        # 热替换为仅剩过期 key 的合法文件：认证继续失败关闭为 401，探针降级。
        _write_atomic(
            path,
            [
                {
                    "key": "api-expired-admin",
                    "tenant": "acme",
                    "role": "admin",
                    "rate_limit": 0,
                    "expires_at": "2020-01-01T00:00:00Z",
                }
            ],
        )
        again = client.post(
            CHECK_URL,
            json=body,
            headers={"X-API-Key": "api-expired-admin"},
        )
        assert again.status_code == 401
        degraded = client.get("/healthz").json()
        assert degraded["status"] == "degraded"
        assert degraded["auth"]["healthy"] is False
        assert degraded["auth"]["keys"] == 1
        assert degraded["auth"]["active"] == 0
        assert degraded["auth"]["expired"] == 1
        assert degraded["auth"]["reloads"] == 1
        assert degraded["auth"]["last_error"] is None
        not_ready = client.get("/readyz")
        assert not_ready.status_code == 503
        assert not_ready.json()["checks"]["auth"] == "failed"
        # 所有 key 都过期后 /metrics 的 admin 鉴权同样拒绝。
        assert client.get("/metrics", headers=active_headers).status_code == 401


def test_mcp_overlap_rotation_expiry_and_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("mcp")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(
        path,
        [
            {
                "key": "mcp-ring-old",
                "tenant": "acme",
                "expires_at": "2099-01-01T00:00:00Z",
            },
            {"key": "mcp-ring-new", "tenant": "acme"},
        ],
    )
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "0")
    audit_path = tmp_path / "mcp-audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))

    class _FakeClient:
        host = "10.0.0.9"

    class _FakeRequest:
        def __init__(self, key: str) -> None:
            self.headers = {"X-API-Key": key}
            self.client = _FakeClient()

    current: dict[str, _FakeRequest] = {"req": _FakeRequest("mcp-ring-old")}
    monkeypatch.setattr(mcp_server, "_current_http_request", lambda: current["req"])
    mcp_server._reset_runtime_state()
    try:
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"
        current["req"] = _FakeRequest("mcp-ring-new")
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"
        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks["auth"] == "ok"
        assert auth_summary["healthy"] is True
        assert auth_summary["keys"] == 2
        assert auth_summary["active"] == 2
        assert auth_summary["expired"] == 0

        _write_atomic(
            path,
            [
                {
                    "key": "mcp-ring-old",
                    "tenant": "acme",
                    "expires_at": "2020-01-01T00:00:00Z",
                },
                {
                    "key": "mcp-ring-new",
                    "tenant": "acme",
                    "expires_at": "2099-01-01T00:00:00Z",
                },
            ],
        )
        current["req"] = _FakeRequest("mcp-ring-old")
        with pytest.raises(PermissionError, match="invalid X-API-Key"):
            mcp_server.check_compliance("正常描述")
        current["req"] = _FakeRequest("mcp-ring-new")
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"
        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks["auth"] == "ok"
        assert auth_summary["healthy"] is True
        assert auth_summary["keys"] == 2
        assert auth_summary["active"] == 1
        assert auth_summary["expired"] == 1

        _write_atomic(
            path,
            [
                {
                    "key": "mcp-ring-old",
                    "tenant": "acme",
                    "expires_at": "2020-01-01T00:00:00Z",
                }
            ],
        )
        current["req"] = _FakeRequest("mcp-ring-new")
        with pytest.raises(PermissionError, match="invalid X-API-Key"):
            mcp_server.check_compliance("正常描述")
        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks["auth"] == "failed"
        assert auth_summary["healthy"] is False
        assert auth_summary["keys"] == 1
        assert auth_summary["active"] == 0
        assert auth_summary["expired"] == 1
        entries = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
        ]
        assert any(entry.get("code") == 1004 for entry in entries)
        assert "mcp-ring-old" not in audit_path.read_text(encoding="utf-8")
        assert "mcp-ring-new" not in audit_path.read_text(encoding="utf-8")
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_http_middleware_rejects_expired_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("mcp")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(
        path,
        [
            {
                "key": "mcp-http-old",
                "tenant": "acme",
                "expires_at": "2020-01-01T00:00:00Z",
            },
            {"key": "mcp-http-new", "tenant": "acme"},
        ],
    )
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")

    async def dummy_app(scope, receive, send):  # type: ignore[no-untyped-def]
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"ok":true}'})

    try:
        wrapped = mcp_server._McpHttpAuthMiddleware(dummy_app)
        with TestClient(wrapped) as client:
            old = client.post("/mcp", json={}, headers={"X-API-Key": "mcp-http-old"})
            assert old.status_code == 401
            assert old.json()["error"]["code"] == -32001
            new = client.post("/mcp", json={}, headers={"X-API-Key": "mcp-http-new"})
            assert new.status_code == 200
            health = client.get("/healthz").json()
            assert health["status"] == "ok"
            assert health["auth"]["keys"] == 2
            assert health["auth"]["active"] == 1
            assert health["auth"]["expired"] == 1

            _write_atomic(
                path,
                [
                    {
                        "key": "mcp-http-old",
                        "tenant": "acme",
                        "expires_at": "2020-01-01T00:00:00Z",
                    }
                ],
            )
            again = client.post("/mcp", json={}, headers={"X-API-Key": "mcp-http-old"})
            assert again.status_code == 401
            degraded = client.get("/healthz").json()
            assert degraded["status"] == "degraded"
            assert degraded["auth"]["healthy"] is False
            assert degraded["auth"]["active"] == 0
            assert degraded["auth"]["expired"] == 1
            ready = client.get("/readyz")
            assert ready.status_code == 503
            assert ready.json()["checks"]["auth"] == "failed"
    finally:
        mcp_server._reset_runtime_state()


def test_production_config_rejects_store_with_only_expired_keys(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [{"key": "old-key", "tenant": "acme", "expires_at": "2020-01-01T00:00:00Z"}]
        ),
    )
    store = ApiKeyStore.from_env()
    state = SimpleNamespace(
        key_store=store,
        docs_enabled=False,
        audit=SimpleNamespace(
            path=Path("/tmp/audit.jsonl"),
            enabled=True,
            fail_closed=True,
            max_bytes=1024,
            min_free_bytes=67108864,
            last_error=None,
        ),
        max_request_bytes=1024,
        max_text_length=100,
        max_batch_size=10,
        limiters=None,
        cors_origins=[],
    )
    errors = production_config_errors(state, cors_origins=[])
    assert errors == ["API key store has no active (non-expired) keys"]


def test_mcp_production_validation_rejects_only_expired_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [{"key": "old-key", "tenant": "acme", "expires_at": "2020-01-01T00:00:00Z"}]
        ),
    )
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    mcp_server._reset_runtime_state()
    try:
        with pytest.raises(
            RuntimeError, match=r"no active \(non-expired\) keys"
        ):
            mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()
