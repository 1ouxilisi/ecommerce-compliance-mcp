"""v0.17.0 生产运行层：请求 ID、请求体限额、安全头、就绪探针、指标与生产配置校验。"""

from __future__ import annotations

import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import mcp_server
from app.main import _cors_origins_from_env, app
from app.runtime import production_config_errors

CHECK_URL = "/api/v1/ecommerce/compliance/check"


@pytest.fixture(autouse=True)
def _clean_runtime_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "API_KEY",
        "API_KEYS",
        "API_KEYS_FILE",
        "APP_ENV",
        "AUDIT_LOG_PATH",
        "AUDIT_HMAC_KEY",
        "AUDIT_MAX_BYTES",
        "AUDIT_ANCHOR_PATH",
        "AUDIT_ANCHOR_HISTORY_PATH",
        "AUDIT_FAIL_CLOSED",
        "CORS_ALLOW_ORIGINS",
        "MAX_REQUEST_BYTES",
        "RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_BACKEND",
        "RATE_LIMIT_DB_PATH",
        "RATE_LIMIT_BUSY_TIMEOUT_MS",
        "MCP_AUTH_REQUIRED",
        "MCP_RATE_LIMIT_PER_MINUTE",
        "ACCESS_LOG_ENABLED",
    ):
        monkeypatch.delenv(name, raising=False)


def test_request_id_and_security_headers() -> None:
    with TestClient(app) as client:
        resp = client.post(
            CHECK_URL,
            json={"text": "全网最低价"},
            headers={"X-Request-ID": "prod-req-001"},
        )
        assert resp.status_code == 200
        assert resp.headers["X-Request-ID"] == "prod-req-001"
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["X-Frame-Options"] == "DENY"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        assert resp.headers["Cache-Control"] == "no-store"


def test_invalid_request_id_generates_safe_value() -> None:
    with TestClient(app) as client:
        resp = client.get("/healthz", headers={"X-Request-ID": "bad request id!"})
        assert resp.status_code == 200
        assert re.fullmatch(r"[0-9a-f]{16}", resp.headers["X-Request-ID"])


def test_request_body_limit_returns_413(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MAX_REQUEST_BYTES", "128")
    with TestClient(app) as client:
        ok = client.post(CHECK_URL, json={"text": "正常描述"})
        assert ok.status_code == 200
        too_large = client.post(CHECK_URL, json={"text": "违规" * 100})
        assert too_large.status_code == 413
        assert too_large.json() == {
            "code": 1007,
            "msg": "request body too large",
            "data": None,
        }
        assert too_large.headers["X-Request-ID"]


def test_readyz_and_degraded_when_audit_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_path = tmp_path / "audit.jsonl"
    broken_path.mkdir()
    monkeypatch.setenv("AUDIT_LOG_PATH", str(broken_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "0")
    monkeypatch.setenv("AUDIT_VERIFY_ON_START", "0")

    with TestClient(app) as client:
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"
        assert ready.json()["checks"] == {
            "rules": "ok",
            "audit": "ok",
            "rate_limit": "ok",
            "auth": "ok",
        }

        assert client.post(CHECK_URL, json={"text": "正常描述"}).status_code == 200
        not_ready = client.get("/readyz")
        assert not_ready.status_code == 503
        assert not_ready.json()["status"] == "not_ready"
        assert not_ready.json()["checks"]["audit"] == "failed"


def test_metrics_expose_latency_histogram() -> None:
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "正常描述"}).status_code == 200
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_requests_in_flight" in metrics
        assert 'ecommerce_compliance_request_duration_seconds_bucket{le="+Inf"}' in metrics
        assert "ecommerce_compliance_request_duration_seconds_sum" in metrics
        assert "ecommerce_compliance_request_duration_seconds_count" in metrics


def test_metrics_expose_http_responses_by_status() -> None:
    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "正常描述"}).status_code == 200
        assert client.get("/does-not-exist").status_code == 404
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_http_responses_total" in metrics
        assert re.search(
            r'ecommerce_compliance_http_responses_total\{status="200"\} [1-9]\d*', metrics
        )
        assert re.search(
            r'ecommerce_compliance_http_responses_total\{status="404"\} [1-9]\d*', metrics
        )


def test_cors_origins_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    assert _cors_origins_from_env() == ["*"]
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "")
    assert _cors_origins_from_env() == []
    monkeypatch.setenv("CORS_ALLOW_ORIGINS", "https://a.example, https://b.example")
    assert _cors_origins_from_env() == ["https://a.example", "https://b.example"]


def _secure_state(**overrides: object) -> SimpleNamespace:
    data = {
        "key_store": SimpleNamespace(enabled=True),
        "docs_enabled": False,
        "audit": SimpleNamespace(
            path=Path("/data/audit.jsonl"),
            enabled=True,
            fail_closed=True,
            max_bytes=10485760,
            min_free_bytes=67108864,
            verify_on_start=True,
            last_error=None,
        ),
        "max_request_bytes": 1048576,
        "max_text_length": 5000,
        "max_batch_size": 50,
        "limiters": SimpleNamespace(default_limit=60),
    }
    data.update(overrides)
    return SimpleNamespace(**data)


def test_production_config_errors() -> None:
    assert production_config_errors(_secure_state(), cors_origins=[]) == []

    errors = production_config_errors(
        _secure_state(
            key_store=SimpleNamespace(enabled=False),
            docs_enabled=True,
            audit=SimpleNamespace(
                path=None,
                enabled=False,
                fail_closed=False,
                max_bytes=0,
                min_free_bytes=0,
                verify_on_start=False,
                last_error=None,
            ),
            max_request_bytes=0,
            limiters=SimpleNamespace(default_limit=0),
        ),
        cors_origins=["*"],
    )
    joined = "\n".join(errors)
    assert "API_KEY" in joined
    assert "DOCS_ENABLED" in joined
    assert "AUDIT_LOG_PATH" in joined
    assert "AUDIT_FAIL_CLOSED" in joined
    assert "AUDIT_MAX_BYTES" in joined
    assert "AUDIT_MIN_FREE_BYTES" in joined
    assert "CORS_ALLOW_ORIGINS" in joined
    assert "MAX_REQUEST_BYTES" in joined
    assert "RATE_LIMIT_PER_MINUTE" in joined


def test_production_startup_rejects_insecure_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.delenv("API_KEY", raising=False)
    monkeypatch.delenv("API_KEYS", raising=False)
    with pytest.raises(RuntimeError, match="invalid production configuration"):
        with TestClient(app):
            pass


def test_mcp_production_validation(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    mcp_server._reset_runtime_state()
    try:
        monkeypatch.setenv("APP_ENV", "production")
        monkeypatch.setenv("API_KEY", "test-key")
        monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
        monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
        monkeypatch.setenv("AUDIT_MAX_BYTES", "10485760")
        monkeypatch.setenv("MCP_AUTH_REQUIRED", "0")
        with pytest.raises(RuntimeError, match="MCP_AUTH_REQUIRED"):
            mcp_server._initialize_runtime()

        mcp_server._reset_runtime_state()
        monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
        mcp_server._initialize_runtime()
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_http_auth_middleware(monkeypatch: pytest.MonkeyPatch) -> None:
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

    mcp_server._reset_runtime_state()
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    try:
        wrapped = mcp_server._McpHttpAuthMiddleware(dummy_app)
        with TestClient(wrapped) as client:
            missing = client.post("/mcp", json={})
            assert missing.status_code == 401
            assert missing.json()["error"]["code"] == -32001
            wrong = client.post("/mcp", json={}, headers={"X-API-Key": "wrong"})
            assert wrong.status_code == 401
            ok = client.post("/mcp", json={}, headers={"X-API-Key": "test-key"})
            assert ok.status_code == 200
            assert ok.json() == {"ok": True}
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_http_health_and_readyz(monkeypatch: pytest.MonkeyPatch) -> None:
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

    mcp_server._reset_runtime_state()
    monkeypatch.setenv("API_KEY", "test-key")
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    try:
        wrapped = mcp_server._McpHttpAuthMiddleware(dummy_app)
        with TestClient(wrapped) as client:
            health = client.get("/healthz")
            assert health.status_code == 200
            body = health.json()
            assert body["status"] == "ok"
            assert body["transport"] == "streamable-http"
            assert body["checks"] == {
                "rules": "ok",
                "audit": "ok",
                "rate_limit": "ok",
                "auth": "ok",
            }
            assert health.headers["x-content-type-options"] == "nosniff"
            assert health.headers["cache-control"] == "no-store"

            ready = client.get("/readyz")
            assert ready.status_code == 200
            assert ready.json()["status"] == "ready"

            monkeypatch.setattr(
                mcp_server,
                "_get_audit",
                lambda: SimpleNamespace(
                    health=lambda: {
                        "enabled": True,
                        "configured": True,
                        "healthy": False,
                        "fail_closed": True,
                    }
                ),
            )
            degraded = client.get("/healthz")
            assert degraded.status_code == 200
            assert degraded.json()["status"] == "degraded"
            assert degraded.json()["audit"]["healthy"] is False
            not_ready = client.get("/readyz")
            assert not_ready.status_code == 503
            assert not_ready.json()["status"] == "not_ready"
            assert not_ready.json()["checks"]["audit"] == "failed"

            # 探针不要求 X-API-Key，但 /mcp 仍强制鉴权
            assert client.post("/mcp", json={}).status_code == 401
    finally:
        mcp_server._reset_runtime_state()


def test_version_and_container_artifact_consistency() -> None:
    from app import __version__

    root = Path(__file__).resolve().parent.parent
    dockerfile = (root / "Dockerfile").read_text(encoding="utf-8")
    assert f"ARG APP_VERSION={__version__}" in dockerfile
    assert "127.0.0.1:8001/readyz" in dockerfile
    assert "--no-server-header" in dockerfile
    assert "--no-access-log" in dockerfile
    for compose_name in ("docker-compose.yml", "docker-compose.prod.yml"):
        compose = (root / compose_name).read_text(encoding="utf-8")
        assert f'APP_VERSION: "{__version__}"' in compose
        assert f"image: ecommerce-compliance-mcp:{__version__}" in compose
        assert f"image: ecommerce-compliance-mcp:{__version__}-mcp" in compose


def test_load_test_percentile() -> None:
    from scripts.load_test import percentile

    assert percentile([], 95) == 0.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 50) == 20.0
    assert percentile([10.0, 20.0, 30.0, 40.0], 99) == 40.0