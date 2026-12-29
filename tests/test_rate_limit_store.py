"""v0.17.0 SQLite 共享限流：跨实例持久、并发原子性、失败关闭与可观测性。"""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app import mcp_server
from app.main import app
from app.ratelimit import (
    RateLimiterPool,
    RateLimitStoreError,
    SqliteRateLimiterPool,
    create_rate_limiter_pool,
)
from app.runtime import production_config_errors

CHECK_URL = "/api/v1/ecommerce/compliance/check"


@pytest.fixture(autouse=True)
def _clean_rate_limit_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in (
        "RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_BACKEND",
        "RATE_LIMIT_DB_PATH",
        "RATE_LIMIT_BUSY_TIMEOUT_MS",
        "MCP_RATE_LIMIT_PER_MINUTE",
        "MCP_AUTH_REQUIRED",
        "API_KEY",
        "API_KEYS",
        "API_KEYS_FILE",
        "APP_ENV",
        "AUDIT_LOG_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_MAX_BYTES",
        "DOCS_ENABLED",
        "CORS_ALLOW_ORIGINS",
    ):
        monkeypatch.delenv(name, raising=False)


def test_memory_pool_health() -> None:
    pool = RateLimiterPool(default_limit=2)
    assert pool.health() == {"backend": "memory", "healthy": True, "store_errors": 0}
    assert pool.hit("tenant:a") == (True, 0)
    assert pool.hit("tenant:a") == (True, 0)
    assert pool.hit("tenant:a")[0] is False


def test_sqlite_limiter_shared_across_instances_and_persists(tmp_path: Path) -> None:
    db_path = tmp_path / "rate-limit.sqlite3"
    now = [1000.0]

    def clock() -> float:
        return now[0]

    pool_a = SqliteRateLimiterPool(2, str(db_path), clock=clock)
    pool_b = SqliteRateLimiterPool(2, str(db_path), clock=clock)
    try:
        assert pool_a.hit("tenant:acme") == (True, 0)
        now[0] = 1010.0
        assert pool_a.hit("tenant:acme") == (True, 0)
        # 另一实例共享同一数据库与窗口：第 3 次必须被拒绝。
        now[0] = 1030.0
        assert pool_b.hit("tenant:acme") == (False, 30)
        # 窗口滑过第一条（1000）后释放一个名额，第二条（1010）仍在窗口内。
        now[0] = 1060.0
        assert pool_b.hit("tenant:acme") == (True, 0)
        assert pool_b.hit("tenant:acme") == (False, 10)
    finally:
        pool_a.close()
        pool_b.close()


def test_sqlite_limiter_restart_keeps_window(tmp_path: Path) -> None:
    db_path = tmp_path / "rate-limit.sqlite3"
    now = [2000.0]
    pool = SqliteRateLimiterPool(2, str(db_path), clock=lambda: now[0])
    assert pool.hit("ip:127.0.0.1") == (True, 0)
    assert pool.hit("ip:127.0.0.1") == (True, 0)
    pool.close()

    restarted = SqliteRateLimiterPool(2, str(db_path), clock=lambda: now[0])
    try:
        assert restarted.hit("ip:127.0.0.1")[0] is False
        now[0] += 60.0
        assert restarted.hit("ip:127.0.0.1") == (True, 0)
    finally:
        restarted.close()


def test_sqlite_limiter_keys_overrides_and_disabled(tmp_path: Path) -> None:
    pool = SqliteRateLimiterPool(
        1, str(tmp_path / "limits.sqlite3"), clock=lambda: 3000.0
    )
    try:
        assert pool.hit("tenant:a") == (True, 0)
        assert pool.hit("tenant:a")[0] is False
        assert pool.hit("tenant:b") == (True, 0)
        # 覆盖档位使用独立桶，语义与内存实现一致。
        assert pool.hit("tenant:a", 2) == (True, 0)
        assert pool.hit("tenant:a", 2) == (True, 0)
        assert pool.hit("tenant:a", 2)[0] is False
        assert pool.hit("tenant:a", 0) == (True, 0)
        assert pool.hit("tenant:a", -1) == (True, 0)
        assert pool.health() == {"backend": "sqlite", "healthy": True, "store_errors": 0}
    finally:
        pool.close()


def test_sqlite_limiter_concurrent_threads_do_not_overissue(tmp_path: Path) -> None:
    pool = SqliteRateLimiterPool(
        50, str(tmp_path / "threads.sqlite3"), clock=lambda: 4000.0
    )
    try:
        with ThreadPoolExecutor(max_workers=12) as executor:
            results = list(executor.map(lambda _: pool.hit("tenant:concurrent"), range(120)))
        allowed = sum(1 for ok, _ in results if ok)
        assert allowed == 50
        assert len(results) == 120
    finally:
        pool.close()


def test_sqlite_limiter_two_pools_share_quota_atomically(tmp_path: Path) -> None:
    db_path = tmp_path / "shared.sqlite3"
    api_pool = SqliteRateLimiterPool(30, str(db_path), clock=lambda: 5000.0)
    mcp_pool = SqliteRateLimiterPool(30, str(db_path), clock=lambda: 5000.0)
    try:
        pools = [api_pool, mcp_pool]
        with ThreadPoolExecutor(max_workers=12) as executor:
            results = list(
                executor.map(lambda i: pools[i % 2].hit("shared:tenant:x"), range(90))
            )
        assert sum(1 for ok, _ in results if ok) == 30
    finally:
        api_pool.close()
        mcp_pool.close()


def test_sqlite_limiter_closed_store_fails_closed(tmp_path: Path) -> None:
    pool = SqliteRateLimiterPool(5, str(tmp_path / "closed.sqlite3"))
    pool.close()
    with pytest.raises(RateLimitStoreError, match="rate limit store unavailable"):
        pool.hit("tenant:a")
    health = pool.health()
    assert health["healthy"] is False
    assert health["backend"] == "sqlite"


def test_create_rate_limiter_pool_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    memory = create_rate_limiter_pool(5)
    assert isinstance(memory, RateLimiterPool)
    assert memory.backend == "memory"

    monkeypatch.setenv("RATE_LIMIT_BACKEND", "sqlite")
    with pytest.raises(RateLimitStoreError, match="RATE_LIMIT_DB_PATH is required"):
        create_rate_limiter_pool(5)

    monkeypatch.setenv("RATE_LIMIT_DB_PATH", str(tmp_path / "ok.sqlite3"))
    sqlite_pool = create_rate_limiter_pool(5)
    assert isinstance(sqlite_pool, SqliteRateLimiterPool)
    assert sqlite_pool.backend == "sqlite"
    assert sqlite_pool.default_limit == 5
    sqlite_pool.close()

    monkeypatch.setenv("RATE_LIMIT_BACKEND", "redis")
    with pytest.raises(ValueError, match="memory.*sqlite"):
        create_rate_limiter_pool(5)


def test_sqlite_limiter_bad_path_fails_at_startup(tmp_path: Path) -> None:
    bad_path = tmp_path / "missing-dir" / "rate-limit.sqlite3"
    with pytest.raises(RateLimitStoreError, match="failed to initialize sqlite"):
        create_rate_limiter_pool(5, backend="sqlite", db_path=str(bad_path))


def test_api_sqlite_rate_limit_persists_and_exposes_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_BACKEND", "sqlite")
    monkeypatch.setenv("RATE_LIMIT_DB_PATH", str(tmp_path / "api.sqlite3"))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")

    with TestClient(app) as client:
        assert client.post(CHECK_URL, json={"text": "正常描述"}).status_code == 200
        assert client.post(CHECK_URL, json={"text": "正常描述"}).status_code == 200
        limited = client.post(CHECK_URL, json={"text": "正常描述"})
        assert limited.status_code == 429
        assert limited.json()["code"] == 1003
        assert limited.headers["Retry-After"]

        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        assert health.json()["rate_limit"] == {
            "backend": "sqlite",
            "healthy": True,
            "store_errors": 0,
        }
        ready = client.get("/readyz")
        assert ready.status_code == 200
        assert ready.json()["checks"] == {
            "rules": "ok",
            "audit": "ok",
            "rate_limit": "ok",
            "auth": "ok",
        }
        metrics = client.get("/metrics").text
        assert 'ecommerce_compliance_rate_limit_backend_info{backend="sqlite"} 1' in metrics
        assert "ecommerce_compliance_rate_limit_healthy 1" in metrics
        assert "ecommerce_compliance_rate_limit_rejections_total 1" in metrics
        assert "ecommerce_compliance_rate_limit_store_errors_total 0" in metrics
        assert re.search(
            r'ecommerce_compliance_http_responses_total\{status="429"\} 1', metrics
        )

    # 应用重启（新 lifespan / 新连接）后窗口内计数保留，仍被限流。
    with TestClient(app) as client:
        restarted = client.post(CHECK_URL, json={"text": "正常描述"})
        assert restarted.status_code == 429
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_rate_limit_rejections_total 1" in metrics


def test_api_rate_limit_store_failure_returns_503_and_degrades_readyz(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_BACKEND", "sqlite")
    monkeypatch.setenv("RATE_LIMIT_DB_PATH", str(tmp_path / "broken.sqlite3"))
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "5")

    with TestClient(app) as client:
        app.state.limiters.close()
        resp = client.post(CHECK_URL, json={"text": "正常描述"})
        assert resp.status_code == 503
        assert resp.json() == {
            "code": 1008,
            "msg": "rate limit unavailable",
            "data": None,
        }
        metrics = client.get("/metrics").text
        assert "ecommerce_compliance_rate_limit_store_errors_total 1" in metrics
        assert "ecommerce_compliance_rate_limit_healthy 0" in metrics

        ready = client.get("/readyz")
        assert ready.status_code == 503
        assert ready.json()["status"] == "not_ready"
        assert ready.json()["checks"]["rate_limit"] == "failed"
        health = client.get("/healthz")
        assert health.status_code == 200
        assert health.json()["status"] == "degraded"
        assert health.json()["rate_limit"]["healthy"] is False


def test_production_config_rejects_unhealthy_rate_limit_store() -> None:
    state = SimpleNamespace(
        key_store=SimpleNamespace(enabled=True),
        docs_enabled=False,
        audit=SimpleNamespace(
            path=Path("/data/audit.jsonl"),
            enabled=True,
            fail_closed=True,
            max_bytes=10485760,
            min_free_bytes=67108864,
            last_error=None,
        ),
        max_request_bytes=1048576,
        max_text_length=5000,
        max_batch_size=50,
        limiters=SimpleNamespace(
            default_limit=60,
            health=lambda: {"backend": "sqlite", "healthy": False, "store_errors": 3},
        ),
    )
    errors = production_config_errors(state, cors_origins=[])
    assert errors == ["rate limit store is unhealthy"]


def test_mcp_probe_reports_rate_limit_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    mcp_server._reset_runtime_state()
    monkeypatch.setattr(
        mcp_server,
        "_get_limiters",
        lambda: SimpleNamespace(
            health=lambda: {"backend": "sqlite", "healthy": False, "store_errors": 2}
        ),
    )
    try:
        checks, audit_summary, rate_limit_summary, auth_summary = (
            mcp_server._mcp_probe_payload()
        )
        assert checks["rate_limit"] == "failed"
        assert checks["auth"] == "ok"
        assert audit_summary["healthy"] is True
        assert rate_limit_summary["healthy"] is False
        assert auth_summary["healthy"] is True
    finally:
        mcp_server._reset_runtime_state()


def test_mcp_sqlite_backend_shares_env_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RATE_LIMIT_BACKEND", "sqlite")
    monkeypatch.setenv("RATE_LIMIT_DB_PATH", str(tmp_path / "mcp.sqlite3"))
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "3")
    mcp_server._reset_runtime_state()
    try:
        pool = mcp_server._get_limiters()
        assert isinstance(pool, SqliteRateLimiterPool)
        assert pool.default_limit == 3
        assert pool.health()["healthy"] is True
    finally:
        mcp_server._reset_runtime_state()