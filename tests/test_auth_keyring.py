"""v0.16.0 API Key 文件热重载：配置解析、原子轮换、失败关闭与 API/MCP 接入。"""

from __future__ import annotations

import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app import mcp_server
from app.auth import ApiKeyStore, AuthStoreError
from app.main import app
from app.runtime import production_config_errors

CHECK_URL = "/api/v1/ecommerce/compliance/check"
KEY_FILE_NAME = "api_keys.json"


@pytest.fixture(autouse=True)
def _clean_auth_env(monkeypatch: pytest.MonkeyPatch) -> None:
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


def _file_store(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: Any
) -> tuple[Path, ApiKeyStore]:
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, payload)
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    return path, ApiKeyStore.from_env()


def test_file_store_loads_and_overrides_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    payload = [
        {"key": "file-acme-key", "tenant": "acme", "role": "admin", "rate_limit": 120},
        {"key": "file-beta-key", "tenant": "beta"},
    ]
    path, store = _file_store(tmp_path, monkeypatch, payload)
    monkeypatch.setenv("API_KEYS", json.dumps([{"key": "env-key", "tenant": "env"}]))
    monkeypatch.setenv("API_KEY", "legacy-key")
    # 文件模式是从 env 重新构造的权威来源，不叠加 API_KEYS / API_KEY。
    store = ApiKeyStore.from_env()

    assert store.enabled is True
    assert store.authenticate("file-acme-key") is not None
    acme = store.authenticate("file-acme-key")
    assert acme is not None
    assert (acme.tenant, acme.role, acme.rate_limit) == ("acme", "admin", 120)
    beta = store.authenticate("file-beta-key")
    assert beta is not None and beta.tenant == "beta" and beta.role == "tenant"
    assert store.authenticate("env-key") is None
    assert store.authenticate("legacy-key") is None

    health = store.health()
    assert health["source"] == "file"
    assert health["file_configured"] is True
    assert health["enabled"] is True
    assert health["healthy"] is True
    assert health["keys"] == 2
    assert len(str(health["generation"])) == 12
    assert health["reloads"] == 0
    assert health["reload_errors"] == 0
    assert health["last_error"] is None
    assert str(path) not in json.dumps(health)


@pytest.mark.parametrize(
    ("payload", "message"),
    [
        ("not-json", "API_KEYS_FILE must be valid JSON"),
        ('{"key":"x"}', "API_KEYS_FILE must be a JSON array"),
        ("[]", "API_KEYS_FILE must contain at least one API key"),
        ([{"key": "", "tenant": "acme"}], "API_KEYS_FILE[0].key is required"),
        (
            [
                {"key": "same-key", "tenant": "a"},
                {"key": "same-key", "tenant": "b"},
            ],
            "API_KEYS_FILE[1].key is duplicated",
        ),
        (
            [
                {"key": "a-key", "tenant": "acme"},
                {"key": "b-key", "tenant": "acme", "role": "admin"},
            ],
            "API_KEYS_FILE[1].tenant is duplicated with conflicting role or rate_limit",
        ),
        (
            [{"key": "a-key", "tenant": "acme", "role": "root"}],
            "API_KEYS_FILE[0].role must be 'tenant' or 'admin'",
        ),
        (
            [{"key": "a-key", "tenant": "acme", "rate_limit": -1}],
            "API_KEYS_FILE[0].rate_limit must be a non-negative integer",
        ),
    ],
)
def test_file_store_startup_validation_errors(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, payload: Any, message: str
) -> None:
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, payload)
    monkeypatch.setenv("API_KEYS_FILE", str(path))

    with pytest.raises(ValueError, match=message.replace("[", r"\[").replace("]", r"\]")):
        ApiKeyStore.from_env()


def test_file_store_missing_startup_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("API_KEYS_FILE", str(tmp_path / "missing.json"))
    with pytest.raises(ValueError, match="API_KEYS_FILE is not readable"):
        ApiKeyStore.from_env()


def test_file_store_hot_reload_rotates_key_atomically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, store = _file_store(
        tmp_path,
        monkeypatch,
        [{"key": "old-secret", "tenant": "acme", "rate_limit": 120}],
    )
    old_generation = store.health()["generation"]
    assert store.authenticate("old-secret") is not None

    _write_atomic(path, [{"key": "new-secret", "tenant": "acme", "role": "admin"}])

    assert store.authenticate("old-secret") is None
    new_entry = store.authenticate("new-secret")
    assert new_entry is not None
    assert (new_entry.tenant, new_entry.role) == ("acme", "admin")
    health = store.health()
    assert health["healthy"] is True
    assert health["reloads"] == 1
    assert health["reload_errors"] == 0
    assert health["generation"] != old_generation
    assert health["keys"] == 1


def test_file_store_invalid_reload_fails_closed_and_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, store = _file_store(
        tmp_path, monkeypatch, [{"key": "old-secret", "tenant": "acme"}]
    )
    assert store.authenticate("old-secret") is not None

    _write_atomic(path, "{broken json")
    with pytest.raises(AuthStoreError, match="API_KEYS_FILE must be valid JSON"):
        store.authenticate("old-secret")
    # 重复请求同一坏快照不能继续计数，也不得退回旧密钥。
    with pytest.raises(AuthStoreError, match="API_KEYS_FILE must be valid JSON"):
        store.authenticate("old-secret")
    unhealthy = store.health()
    assert unhealthy["healthy"] is False
    assert unhealthy["keys"] == 0
    assert unhealthy["reload_errors"] == 1
    assert unhealthy["last_error"] == "API_KEYS_FILE must be valid JSON"

    _write_atomic(path, [{"key": "new-secret", "tenant": "acme"}])
    assert store.authenticate("old-secret") is None
    assert store.authenticate("new-secret") is not None
    recovered = store.health()
    assert recovered["healthy"] is True
    assert recovered["reloads"] == 1
    assert recovered["reload_errors"] == 1
    assert recovered["last_error"] is None


def test_file_store_deleted_file_fails_closed_until_restored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path, store = _file_store(
        tmp_path, monkeypatch, [{"key": "old-secret", "tenant": "acme"}]
    )
    path.unlink()
    with pytest.raises(AuthStoreError, match="API_KEYS_FILE is not readable"):
        store.authenticate("old-secret")
    assert store.health()["healthy"] is False

    _write_atomic(path, [{"key": "restored-secret", "tenant": "acme"}])
    assert store.authenticate("restored-secret") is not None
    assert store.health()["healthy"] is True


def test_api_file_hot_reload_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, [{"key": "api-old-key", "tenant": "acme", "role": "admin"}])
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "0")

    with TestClient(app) as client:
        assert (
            client.post(
                CHECK_URL,
                json={"text": "这款杯子容量 500 毫升"},
                headers={"X-API-Key": "api-old-key"},
            ).status_code
            == 200
        )
        health = client.get("/healthz").json()
        assert health["status"] == "ok"
        assert health["auth"]["source"] == "file"
        assert health["auth"]["healthy"] is True
        assert health["auth"]["keys"] == 1
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["checks"] == {
            "rules": "ok",
            "audit": "ok",
            "rate_limit": "ok",
            "auth": "ok",
        }

        _write_atomic(path, [{"key": "api-new-key", "tenant": "acme", "role": "admin"}])
        old_resp = client.post(
            CHECK_URL,
            json={"text": "这款杯子容量 500 毫升"},
            headers={"X-API-Key": "api-old-key"},
        )
        assert old_resp.status_code == 401 and old_resp.json()["code"] == 1004
        new_resp = client.post(
            CHECK_URL,
            json={"text": "这款杯子容量 500 毫升"},
            headers={"X-API-Key": "api-new-key"},
        )
        assert new_resp.status_code == 200
        assert client.get("/healthz").json()["auth"]["reloads"] == 1

        _write_atomic(path, "{broken json")
        broken = client.post(
            CHECK_URL,
            json={"text": "这款杯子容量 500 毫升"},
            headers={"X-API-Key": "api-new-key"},
        )
        assert broken.status_code == 503
        assert broken.json() == {
            "code": 1009,
            "msg": "auth store unavailable",
            "data": None,
        }
        degraded = client.get("/healthz").json()
        assert degraded["status"] == "degraded"
        assert degraded["auth"]["healthy"] is False
        assert degraded["auth"]["last_error"] == "API_KEYS_FILE must be valid JSON"
        not_ready = client.get("/readyz")
        assert not_ready.status_code == 503
        assert not_ready.json()["checks"]["auth"] == "failed"

        _write_atomic(path, [{"key": "api-final-key", "tenant": "acme", "role": "admin"}])
        assert (
            client.post(
                CHECK_URL,
                json={"text": "这款杯子容量 500 毫升"},
                headers={"X-API-Key": "api-final-key"},
            ).status_code
            == 200
        )
        metrics = client.get("/metrics", headers={"X-API-Key": "api-final-key"}).text
        assert "ecommerce_compliance_auth_healthy 1" in metrics
        assert 'ecommerce_compliance_auth_source_info{source="file"} 1' in metrics
        assert "ecommerce_compliance_auth_file_configured 1" in metrics
        assert "ecommerce_compliance_auth_keys 1" in metrics
        assert "ecommerce_compliance_auth_reloads_total 2" in metrics
        assert "ecommerce_compliance_auth_reload_errors_total 1" in metrics
        assert "ecommerce_compliance_auth_store_errors_total 1" in metrics


def test_mcp_file_hot_reload_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("mcp")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, [{"key": "mcp-old-key", "tenant": "acme"}])
    monkeypatch.setenv("API_KEYS_FILE", str(path))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "0")
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))

    class _FakeClient:
        host = "10.0.0.9"

    class _FakeRequest:
        def __init__(self, key: str) -> None:
            self.headers = {"X-API-Key": key}
            self.client = _FakeClient()

    current: dict[str, _FakeRequest] = {"req": _FakeRequest("mcp-old-key")}
    monkeypatch.setattr(mcp_server, "_current_http_request", lambda: current["req"])
    mcp_server._reset_runtime_state()
    try:
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"

        _write_atomic(path, [{"key": "mcp-new-key", "tenant": "acme"}])
        current["req"] = _FakeRequest("mcp-old-key")
        with pytest.raises(PermissionError, match="invalid X-API-Key"):
            mcp_server.check_compliance("正常描述")
        current["req"] = _FakeRequest("mcp-new-key")
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"

        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks == {
            "rules": "ok",
            "audit": "ok",
            "rate_limit": "ok",
            "auth": "ok",
        }
        assert auth_summary["source"] == "file"
        assert auth_summary["healthy"] is True
        assert auth_summary["keys"] == 1
        assert auth_summary["reloads"] == 1

        _write_atomic(path, "broken")
        with pytest.raises(RuntimeError, match="auth store unavailable"):
            mcp_server.check_compliance("正常描述")
        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks["auth"] == "failed"
        assert auth_summary["healthy"] is False
        entries = [
            json.loads(line)
            for line in audit_path.read_text(encoding="utf-8").splitlines()
        ]
        assert entries[-1]["code"] == 1009
        assert entries[-1]["status"] == 503
        assert entries[-1]["tenant"] == "mcp-anonymous"
        assert entries[-1]["error"] == "auth store unavailable"
        assert "mcp-new-key" not in audit_path.read_text(encoding="utf-8")

        _write_atomic(path, [{"key": "mcp-final-key", "tenant": "acme"}])
        current["req"] = _FakeRequest("mcp-final-key")
        assert mcp_server.check_compliance("正常描述")["risk_level"] == "none"
        checks, _, _, auth_summary = mcp_server._mcp_probe_payload()
        assert checks["auth"] == "ok"
        assert auth_summary["healthy"] is True
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_http_middleware_returns_503_when_auth_file_broken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    pytest.importorskip("mcp")
    path = tmp_path / KEY_FILE_NAME
    _write_atomic(path, [{"key": "gateway-key", "tenant": "acme"}])
    monkeypatch.setenv("API_KEY", "unused-legacy")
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
            assert (
                client.post("/mcp", json={}, headers={"X-API-Key": "gateway-key"}).status_code
                == 200
            )
            _write_atomic(path, "[]")
            broken = client.post("/mcp", json={}, headers={"X-API-Key": "gateway-key"})
            assert broken.status_code == 503
            assert broken.json()["error"] == {
                "code": -32010,
                "message": "auth store unavailable",
            }
            ready = client.get("/readyz")
            assert ready.status_code == 503
            assert ready.json()["checks"]["auth"] == "failed"
            health = client.get("/healthz").json()
            assert health["status"] == "degraded"
            assert health["auth"]["healthy"] is False
    finally:
        mcp_server._reset_runtime_state()


def test_production_config_rejects_unhealthy_auth_store() -> None:
    unhealthy_store = SimpleNamespace(
        enabled=True,
        health=lambda: {"healthy": False},
    )
    state = SimpleNamespace(
        key_store=unhealthy_store,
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
    assert errors == ["API key store is unhealthy"]