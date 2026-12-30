"""FastAPI 入口：单条检测、批量检测、规则查询与审计摘要。"""

from __future__ import annotations

import logging
import os
import tempfile
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, PlainTextResponse, StreamingResponse
from starlette.background import BackgroundTask

from . import __version__
from .audit import (
    AuditExportStreamError,
    AuditLog,
    AuditRetentionError,
    hash_texts,
    sanitize_request_id,
    utc_now,
)
from .auth import ApiKeyStore, AuthStoreError
from .engine import ComplianceEngine, load_rules
from .metrics import DURATION_BUCKETS, Metrics
from .ratelimit import RateLimiterPool, RateLimitStoreError, create_rate_limiter_pool
from .runtime import (
    DEFAULT_MAX_REQUEST_BYTES,
    RuntimeMiddleware,
    configure_logging,
    production_config_errors,
)
from .schemas import BatchCheckRequest, CheckOptions, CheckRequest
from .service import CheckInputError, build_batch_result, rules_summary, validate_text

logger = logging.getLogger("ecommerce_compliance")

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "ecommerce_rules.json"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _rate_limit_health(state: Any) -> dict[str, Any]:
    pool = getattr(state, "limiters", None)
    if pool is None:
        return {"backend": "none", "healthy": True, "store_errors": 0}
    health_fn = getattr(pool, "health", None)
    if callable(health_fn):
        result = health_fn()
        if isinstance(result, dict):
            return result
    return {
        "backend": str(getattr(pool, "backend", "unknown")),
        "healthy": True,
        "store_errors": 0,
    }


def _auth_health(state: Any) -> dict[str, Any]:
    store = getattr(state, "key_store", None)
    if store is None:
        return {
            "source": "none",
            "configured": False,
            "enabled": False,
            "healthy": True,
            "file_configured": False,
            "keys": 0,
            "active": 0,
            "expired": 0,
            "generation": None,
            "reloads": 0,
            "reload_errors": 0,
            "last_error": None,
        }
    health_fn = getattr(store, "health", None)
    if callable(health_fn):
        result = health_fn()
        if isinstance(result, dict):
            return result
    enabled = bool(getattr(store, "enabled", False))
    return {
        "source": "env" if enabled else "none",
        "configured": enabled,
        "enabled": enabled,
        "healthy": True,
        "file_configured": False,
        "keys": 0,
        "active": 0,
        "expired": 0,
        "generation": None,
        "reloads": 0,
        "reload_errors": 0,
        "last_error": None,
    }


def error_response(
    code: int,
    msg: str,
    status_code: int = 200,
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"code": code, "msg": msg, "data": None},
        headers=headers,
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging()
    rules_path = Path(os.getenv("RULES_PATH", str(DEFAULT_RULES_PATH)))
    ruleset = load_rules(rules_path)
    app.state.engine = ComplianceEngine(ruleset)
    app.state.max_text_length = _env_int("MAX_TEXT_LENGTH", 5000)
    app.state.max_batch_size = _env_int("MAX_BATCH_SIZE", 50)
    app.state.max_request_bytes = _env_int("MAX_REQUEST_BYTES", DEFAULT_MAX_REQUEST_BYTES)
    app.state.access_log_enabled = _env_bool("ACCESS_LOG_ENABLED", True)
    app.state.docs_enabled = _DOCS_ENABLED
    app.state.app_env = (os.getenv("APP_ENV", "development") or "development").strip().lower()
    app.state.key_store = ApiKeyStore.from_env()
    app.state.limiters = create_rate_limiter_pool(
        _env_int("RATE_LIMIT_PER_MINUTE", 10)
    )
    app.state.audit = AuditLog(os.getenv("AUDIT_LOG_PATH", "").strip())
    app.state.audit.run_startup_verification()
    app.state.audit.run_startup_storage_check()
    app.state.audit.run_startup_retention()
    app.state.metrics = Metrics()
    if app.state.app_env in ("production", "prod"):
        config_errors = production_config_errors(
            app.state, cors_origins=list(getattr(app.state, "cors_origins", []))
        )
        if config_errors:
            message = "invalid production configuration: " + "; ".join(config_errors)
            logger.error(message)
            raise RuntimeError(message)
    app.state.auto_retention_scheduler_started = (
        app.state.audit.start_auto_retention_scheduler()
    )
    auth_health = app.state.key_store.health()
    logger.info(
        "service started: version=%s app_env=%s rules=%s groups=%d keywords=%d "
        "auth_enabled=%s auth_source=%s auth_keys=%d auth_active=%d auth_expired=%d "
        "audit_enabled=%s "
        "audit_fail_closed=%s audit_verify_on_start=%s audit_min_free_bytes=%d "
        "audit_fsync=%s audit_dir_fsync=%s "
        "audit_retention_segments=%d audit_retention_max_bytes=%d "
        "audit_retention_max_age_seconds=%d audit_retention_auto_interval_seconds=%d "
        "audit_retention_auto_overdue_grace_seconds=%d "
        "audit_retention_auto_lock_timeout_seconds=%d "
        "audit_retention_auto_jitter_seconds=%d "
        "audit_retention_auto_backoff_max_seconds=%d "
        "audit_retention_auto_history_size=%d "
        "audit_retention_auto_control_shared=%s "
        "audit_retention_manifest=%s "
        "docs_enabled=%s max_request_bytes=%d "
        "cors_origins=%d rate_limit_backend=%s",
        __version__,
        app.state.app_env,
        ruleset.version,
        len(ruleset.groups),
        ruleset.keyword_count,
        app.state.key_store.enabled,
        auth_health.get("source", "unknown"),
        int(auth_health.get("keys", 0)),
        int(auth_health.get("active", 0)),
        int(auth_health.get("expired", 0)),
        app.state.audit.enabled,
        app.state.audit.fail_closed,
        app.state.audit.verify_on_start,
        app.state.audit.min_free_bytes,
        app.state.audit.fsync,
        app.state.audit.dir_fsync_enabled,
        app.state.audit.retention_segments,
        app.state.audit.retention_max_bytes,
        app.state.audit.retention_max_age_seconds,
        app.state.audit.auto_retention_interval_seconds,
        app.state.audit.auto_retention_overdue_grace_seconds,
        app.state.audit.auto_retention_lock_timeout_seconds,
        app.state.audit.auto_retention_jitter_seconds,
        app.state.audit.auto_retention_backoff_max_seconds,
        app.state.audit.auto_retention_history_size,
        app.state.audit.auto_retention_control_path is not None,
        bool(
            app.state.audit.retention_manifest_path is not None
            and app.state.audit.retention_manifest_path.exists()
        ),
        app.state.docs_enabled,
        app.state.max_request_bytes,
        len(getattr(app.state, "cors_origins", [])),
        getattr(app.state.limiters, "backend", "unknown"),
    )
    try:
        yield
    finally:
        try:
            app.state.audit.stop_auto_retention_scheduler()
        except Exception:  # pragma: no cover - 关闭阶段兜底
            logger.exception("failed to stop audit auto retention scheduler")
        close = getattr(app.state.limiters, "close", None)
        if callable(close):
            close()


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


_DOCS_ENABLED = _env_bool("DOCS_ENABLED", True)

app = FastAPI(
    title="电商直播话术合规校验服务",
    description="面向智能体与自动化营销流程的营销话术前置风险预审接口。",
    version=__version__,
    docs_url="/docs" if _DOCS_ENABLED else None,
    redoc_url="/redoc" if _DOCS_ENABLED else None,
    openapi_url="/openapi.json" if _DOCS_ENABLED else None,
    lifespan=lifespan,
)


@app.middleware("http")
async def access_guard(request: Request, call_next):
    """统一处理 X-API-Key 鉴权与限流：优先按租户配额，未启用鉴权时按 IP。"""
    path = request.url.path
    entry = None
    store: ApiKeyStore | None = getattr(request.app.state, "key_store", None)
    metrics: Metrics | None = getattr(request.app.state, "metrics", None)

    if store is not None and (path.startswith("/api/") or path == "/metrics"):
        try:
            store.ensure_available()
            if store.enabled:
                entry = store.authenticate(request.headers.get("x-api-key"))
                if entry is None:
                    return error_response(1004, "unauthorized", status_code=401)
        except AuthStoreError:
            logger.error("api key store unavailable")
            if metrics is not None:
                metrics.record_auth_store_error()
            return error_response(1009, "auth store unavailable", status_code=503)
    request.state.api_key = entry

    # 多租户模式下，全局运行指标仅 admin 可读；未启用鉴权时保持开放。
    if path == "/metrics" and entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)

    # 限流覆盖 ecommerce 业务接口；/api/v1/audit/summary 仅做鉴权，不占用租户检测配额。
    if path.startswith("/api/v1/ecommerce/"):
        pool: RateLimiterPool | None = getattr(request.app.state, "limiters", None)
        if pool is not None:
            if entry is not None:
                scope_key = f"tenant:{entry.tenant}"
                override = entry.rate_limit
            else:
                client_host = request.client.host if request.client else "unknown"
                scope_key = f"ip:{client_host}"
                override = None
            try:
                allowed, retry_after = pool.hit(scope_key, override)
            except RateLimitStoreError:
                logger.error("rate limit store unavailable")
                if metrics is not None:
                    metrics.record_rate_limit_store_error()
                return error_response(1008, "rate limit unavailable", status_code=503)
            if not allowed:
                if metrics is not None:
                    metrics.record_rate_limit_rejection()
                return error_response(
                    1003,
                    "rate limit exceeded",
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                )
    return await call_next(request)


def _cors_origins_from_env() -> list[str]:
    raw = os.getenv("CORS_ALLOW_ORIGINS")
    if raw is None:
        # 未显式配置时保持本地开发兼容；生产模式由配置校验禁止 '*'
        return ["*"]
    return [item.strip() for item in raw.split(",") if item.strip()]


CORS_ALLOW_ORIGINS = _cors_origins_from_env()
app.state.cors_origins = CORS_ALLOW_ORIGINS
if CORS_ALLOW_ORIGINS:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ALLOW_ORIGINS,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
        expose_headers=["X-Request-ID"],
    )
# RuntimeMiddleware 最后添加，作为最外层统一处理请求 ID、请求体上限、安全头、访问日志与延迟指标
app.add_middleware(RuntimeMiddleware)


@app.exception_handler(RequestValidationError)
async def on_validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
    logger.warning("invalid request: %s", exc.errors())
    return error_response(1002, "invalid request parameters")


@app.exception_handler(Exception)
async def on_unhandled_error(request: Request, exc: Exception) -> JSONResponse:
    logger.exception("unhandled error: %s", exc)
    return error_response(5000, "internal server error", status_code=500)


@app.get("/")
async def root() -> dict[str, Any]:
    return {
        "service": "ecommerce-compliance-mcp",
        "version": __version__,
        "docs": "/docs",
        "health": "/healthz",
    }


@app.get("/healthz")
async def healthz(request: Request) -> dict[str, Any]:
    ruleset = request.app.state.engine.ruleset
    audit: AuditLog | None = getattr(request.app.state, "audit", None)
    audit_health = audit.health() if audit is not None else {
        "enabled": False,
        "configured": False,
        "healthy": True,
        "fail_closed": False,
    }
    rate_limit_health = _rate_limit_health(request.app.state)
    auth_health = _auth_health(request.app.state)
    healthy = (
        bool(audit_health["healthy"])
        and bool(rate_limit_health.get("healthy", True))
        and bool(auth_health.get("healthy", True))
    )
    return {
        "status": "ok" if healthy else "degraded",
        "service_version": __version__,
        **ruleset.metadata(),
        "audit": audit_health,
        "rate_limit": rate_limit_health,
        "auth": auth_health,
    }


@app.get("/readyz")
async def readyz(request: Request) -> Any:
    """就绪探针：规则引擎、审计运行时、限流存储与 API Key 存储均健康时返回 200，否则返回 503。"""
    engine = getattr(request.app.state, "engine", None)
    audit: AuditLog | None = getattr(request.app.state, "audit", None)
    audit_health = audit.health() if audit is not None else {
        "enabled": False,
        "configured": False,
        "healthy": True,
        "fail_closed": False,
    }
    rate_limit_health = _rate_limit_health(request.app.state)
    auth_health = _auth_health(request.app.state)
    checks = {
        "rules": "ok" if engine is not None else "failed",
        "audit": "ok" if bool(audit_health.get("healthy")) else "failed",
        "rate_limit": "ok" if bool(rate_limit_health.get("healthy", True)) else "failed",
        "auth": "ok" if bool(auth_health.get("healthy", True)) else "failed",
    }
    ready = all(value == "ok" for value in checks.values())
    body = {
        "status": "ready" if ready else "not_ready",
        "service_version": __version__,
        "checks": checks,
    }
    if not ready:
        return JSONResponse(status_code=503, content=body)
    return body


@app.get("/metrics", include_in_schema=False)
async def metrics_endpoint(request: Request) -> PlainTextResponse:
    metrics: Metrics = request.app.state.metrics
    snapshot = metrics.snapshot()
    meta = request.app.state.engine.ruleset.metadata()
    audit: AuditLog | None = getattr(request.app.state, "audit", None)
    audit_status = audit.status() if audit is not None else {
        "enabled": False,
        "healthy": True,
        "fail_closed": False,
        "signing_configured": False,
        "trusted_public_key_count": 0,
        "revoked_key_count": 0,
        "revocation_list_configured": False,
        "revocation_list_version": None,
        "revocation_list_load_count": 0,
        "anchor_history_configured": False,
        "startup_verify_enabled": False,
        "startup_verify_performed": False,
        "startup_verify_valid": None,
        "min_free_bytes": 0,
        "fsync_enabled": False,
        "dir_fsync_enabled": False,
        "retention_segments": 0,
        "retention_max_bytes": 0,
        "retention_max_age_seconds": 0,
        "retention_retained_bytes": 0,
        "retention_over_budget": False,
        "retention_over_age": False,
        "retention_pruned_segments": 0,
        "retention_pruned_bytes": 0,
        "startup_retention_checked": False,
        "startup_retention_pruned_segments": 0,
        "startup_retention_pruned_bytes": 0,
        "startup_retention_manifest_updated": False,
        "manual_retention_checked": False,
        "manual_retention_pruned_segments": 0,
        "manual_retention_pruned_bytes": 0,
        "manual_retention_manifest_updated": False,
        "auto_retention_enabled": False,
        "auto_retention_interval_seconds": 0,
        "auto_retention_jitter_seconds": 0,
        "auto_retention_backoff_max_seconds": 0,
        "auto_retention_scheduler_expected": False,
        "auto_retention_next_delay_seconds": 0.0,
        "auto_retention_last_jitter_seconds": 0.0,
        "auto_retention_backoff_active": False,
        "auto_retention_history_size": 0,
        "auto_retention_recent_runs": [],
        "auto_retention_recoveries": 0,
        "auto_retention_last_failure_at": None,
        "auto_retention_last_failure_error": None,
        "auto_retention_paused": False,
        "auto_retention_pauses": 0,
        "auto_retention_resumes": 0,
        "auto_retention_control_shared": False,
        "auto_retention_control_sequence": 0,
        "auto_retention_control_sync_errors": 0,
        "auto_retention_control_last_sync_error": None,
        "auto_retention_control_signature_required": False,
        "auto_retention_control_signed": False,
        "auto_retention_control_signature_key_id": None,
        "auto_retention_control_anchor_configured": False,
        "auto_retention_control_anchor_sequence": 0,
        "auto_retention_control_anchor_hash": None,
        "auto_retention_control_anchor_entries": 0,
        "auto_retention_control_witness_configured": False,
        "auto_retention_control_witness_sequence": 0,
        "auto_retention_control_witness_hash": None,
        "auto_retention_control_witness_entries": 0,
        "auto_retention_control_witness_pin_configured": False,
        "auto_retention_control_witness_pin_sequence": 0,
        "auto_retention_control_witness_pin_hash": None,
        "auto_retention_control_witness_pin_entries": 0,
        "auto_retention_control_witness_pin_lag_entries": 0,
        "auto_retention_scheduler_running": False,
        "auto_retention_scheduler_degraded": False,
        "auto_retention_overdue": False,
        "auto_retention_overdue_grace_seconds": 0,
        "auto_retention_last_duration_seconds": 0.0,
        "auto_retention_lock_timeout_seconds": 0,
        "auto_retention_lock_timeouts": 0,
        "auto_retention_last_lock_wait_seconds": 0.0,
        "auto_retention_last_crypto_lock_wait_seconds": 0.0,
        "auto_retention_last_instance_lock_wait_seconds": 0.0,
        "auto_retention_last_file_lock_wait_seconds": 0.0,
        "auto_retention_runs": 0,
        "auto_retention_failures": 0,
        "auto_retention_consecutive_failures": 0,
        "auto_retention_checked": False,
        "auto_retention_changed": False,
        "auto_retention_pruned_segments": 0,
        "auto_retention_pruned_bytes": 0,
        "auto_retention_manifest_updated": False,
        "auto_retention_manifest_updates": 0,
        "disk_free_bytes": None,
        "disk_low": False,
        "startup_disk_checked": False,
        "startup_disk_free_bytes": None,
        "startup_disk_low": None,
        "records_written": 0,
        "write_failures": 0,
        "anchor_writes": 0,
        "anchor_failures": 0,
        "consecutive_failures": 0,
    }
    rate_limit_status = _rate_limit_health(request.app.state)
    auth_status = _auth_health(request.app.state)
    lines = [
        "# HELP ecommerce_compliance_http_requests_total Total HTTP requests.",
        "# TYPE ecommerce_compliance_http_requests_total counter",
        f"ecommerce_compliance_http_requests_total {int(snapshot['requests_total'])}",
        "# HELP ecommerce_compliance_http_responses_total Total HTTP responses by status code.",
        "# TYPE ecommerce_compliance_http_responses_total counter",
        *[
            f'ecommerce_compliance_http_responses_total{{status="{status}"}} {count}'
            for status, count in snapshot["status_counts"].items()
        ],
        "# HELP ecommerce_compliance_http_errors_total Total HTTP 5xx responses.",
        "# TYPE ecommerce_compliance_http_errors_total counter",
        f"ecommerce_compliance_http_errors_total {int(snapshot['errors_total'])}",
        "# HELP ecommerce_compliance_checks_total Total compliance check requests.",
        "# TYPE ecommerce_compliance_checks_total counter",
        f"ecommerce_compliance_checks_total {int(snapshot['checks_total'])}",
        "# HELP ecommerce_compliance_requests_in_flight Current in-flight HTTP requests.",
        "# TYPE ecommerce_compliance_requests_in_flight gauge",
        f"ecommerce_compliance_requests_in_flight {int(snapshot['requests_in_flight'])}",
        "# HELP ecommerce_compliance_request_duration_seconds HTTP request latency in seconds.",
        "# TYPE ecommerce_compliance_request_duration_seconds histogram",
        *[
            f'ecommerce_compliance_request_duration_seconds_bucket{{le="{bound}"}} '
            f"{int(snapshot['duration_buckets'][index])}"
            for index, bound in enumerate(DURATION_BUCKETS)
        ],
        f'ecommerce_compliance_request_duration_seconds_bucket{{le="+Inf"}} '
        f"{int(snapshot['duration_count'])}",
        f"ecommerce_compliance_request_duration_seconds_sum {float(snapshot['duration_sum']):.6f}",
        f"ecommerce_compliance_request_duration_seconds_count {int(snapshot['duration_count'])}",
        "# HELP ecommerce_compliance_uptime_seconds Process uptime in seconds.",
        "# TYPE ecommerce_compliance_uptime_seconds gauge",
        f"ecommerce_compliance_uptime_seconds {float(snapshot['uptime_seconds']):.3f}",
        "# HELP ecommerce_compliance_rules Loaded rule counts.",
        "# TYPE ecommerce_compliance_rules gauge",
        f'ecommerce_compliance_rules{{kind="groups"}} {meta["groups"]}',
        f'ecommerce_compliance_rules{{kind="keywords"}} {meta["keywords"]}',
        f'ecommerce_compliance_rules{{kind="patterns"}} {meta["patterns"]}',
        "# HELP ecommerce_compliance_info Service build information.",
        "# TYPE ecommerce_compliance_info gauge",
        f'ecommerce_compliance_info{{version="{__version__}",rule_version="{meta["rule_version"]}"}} 1',
        "# HELP ecommerce_compliance_audit_enabled Whether audit logging is enabled.",
        "# TYPE ecommerce_compliance_audit_enabled gauge",
        f"ecommerce_compliance_audit_enabled {int(bool(audit_status['enabled']))}",
        "# HELP ecommerce_compliance_audit_healthy Whether audit runtime is healthy (no consecutive write failures).",
        "# TYPE ecommerce_compliance_audit_healthy gauge",
        f"ecommerce_compliance_audit_healthy {int(bool(audit_status['healthy']))}",
        "# HELP ecommerce_compliance_audit_fail_closed Whether audit failures reject successful check responses.",
        "# TYPE ecommerce_compliance_audit_fail_closed gauge",
        f"ecommerce_compliance_audit_fail_closed {int(bool(audit_status['fail_closed']))}",
        "# HELP ecommerce_compliance_audit_signing_configured Whether the Ed25519 audit signing key is loaded.",
        "# TYPE ecommerce_compliance_audit_signing_configured gauge",
        f"ecommerce_compliance_audit_signing_configured {int(bool(audit_status['signing_configured']))}",
        "# HELP ecommerce_compliance_audit_trusted_public_keys Number of additional trusted Ed25519 public keys for anchor verification/rotation.",
        "# TYPE ecommerce_compliance_audit_trusted_public_keys gauge",
        f"ecommerce_compliance_audit_trusted_public_keys {int(audit_status.get('trusted_public_key_count', 0))}",
        "# HELP ecommerce_compliance_audit_revoked_keys Number of revoked Ed25519 signing key IDs.",
        "# TYPE ecommerce_compliance_audit_revoked_keys gauge",
        f"ecommerce_compliance_audit_revoked_keys {int(audit_status.get('revoked_key_count', 0))}",
        "# HELP ecommerce_compliance_audit_revocation_list_configured Whether a signed revocation list is configured.",
        "# TYPE ecommerce_compliance_audit_revocation_list_configured gauge",
        f"ecommerce_compliance_audit_revocation_list_configured {int(bool(audit_status.get('revocation_list_configured', False)))}",
        "# HELP ecommerce_compliance_audit_revocation_list_version Currently loaded signed revocation list crl_version (0 if none).",
        "# TYPE ecommerce_compliance_audit_revocation_list_version gauge",
        f"ecommerce_compliance_audit_revocation_list_version {int(audit_status.get('revocation_list_version') or 0)}",
        "# HELP ecommerce_compliance_audit_revocation_list_loads_total Successful signed revocation list loads in this process.",
        "# TYPE ecommerce_compliance_audit_revocation_list_loads_total counter",
        f"ecommerce_compliance_audit_revocation_list_loads_total {int(audit_status.get('revocation_list_load_count', 0))}",
        "# HELP ecommerce_compliance_audit_anchor_history_configured Whether an append-only anchor history journal is configured.",
        "# TYPE ecommerce_compliance_audit_anchor_history_configured gauge",
        f"ecommerce_compliance_audit_anchor_history_configured {int(bool(audit_status.get('anchor_history_configured', False)))}",
        "# HELP ecommerce_compliance_audit_startup_verify_enabled Whether startup audit chain verification is enabled.",
        "# TYPE ecommerce_compliance_audit_startup_verify_enabled gauge",
        f"ecommerce_compliance_audit_startup_verify_enabled {int(bool(audit_status.get('startup_verify_enabled', False)))}",
        "# HELP ecommerce_compliance_audit_startup_verify_valid Whether the startup audit chain verification ran and passed (1) or not (0).",
        "# TYPE ecommerce_compliance_audit_startup_verify_valid gauge",
        f"ecommerce_compliance_audit_startup_verify_valid {int(bool(audit_status.get('startup_verify_valid', False)))}",
        "# HELP ecommerce_compliance_audit_disk_free_bytes Audit directory filesystem free bytes.",
        "# TYPE ecommerce_compliance_audit_disk_free_bytes gauge",
        f"ecommerce_compliance_audit_disk_free_bytes {int(audit_status.get('disk_free_bytes') or 0)}",
        "# HELP ecommerce_compliance_audit_disk_min_free_bytes Configured minimum free bytes reserve for audit storage.",
        "# TYPE ecommerce_compliance_audit_disk_min_free_bytes gauge",
        f"ecommerce_compliance_audit_disk_min_free_bytes {int(audit_status.get('min_free_bytes', 0))}",
        "# HELP ecommerce_compliance_audit_disk_low Whether audit storage free bytes are below the configured reserve.",
        "# TYPE ecommerce_compliance_audit_disk_low gauge",
        f"ecommerce_compliance_audit_disk_low {int(bool(audit_status.get('disk_low', False)))}",
        "# HELP ecommerce_compliance_audit_fsync_enabled Whether each audit append is flushed and fsynced before anchor update.",
        "# TYPE ecommerce_compliance_audit_fsync_enabled gauge",
        f"ecommerce_compliance_audit_fsync_enabled {int(bool(audit_status.get('fsync_enabled', False)))}",
        "# HELP ecommerce_compliance_audit_dir_fsync_enabled Whether audit directory entries are fsynced after append, rotation and anchor replace.",
        "# TYPE ecommerce_compliance_audit_dir_fsync_enabled gauge",
        f"ecommerce_compliance_audit_dir_fsync_enabled {int(bool(audit_status.get('dir_fsync_enabled', False)))}",
        "# HELP ecommerce_compliance_audit_retention_segments Configured maximum archived audit segments to retain (0 disables pruning).",
        "# TYPE ecommerce_compliance_audit_retention_segments gauge",
        f"ecommerce_compliance_audit_retention_segments {int(audit_status.get('retention_segments', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_retention_max_bytes Configured maximum bytes of archived audit segments to retain (0 disables byte budget).",
        "# TYPE ecommerce_compliance_audit_retention_max_bytes gauge",
        f"ecommerce_compliance_audit_retention_max_bytes {int(audit_status.get('retention_max_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_retention_max_age_seconds Configured maximum archive segment age in seconds (0 disables age limit).",
        "# TYPE ecommerce_compliance_audit_retention_max_age_seconds gauge",
        f"ecommerce_compliance_audit_retention_max_age_seconds {int(audit_status.get('retention_max_age_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_retention_retained_bytes Total bytes of archived audit segments currently retained on disk.",
        "# TYPE ecommerce_compliance_audit_retention_retained_bytes gauge",
        f"ecommerce_compliance_audit_retention_retained_bytes {int(audit_status.get('retention_retained_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_retention_over_budget Whether retained archived audit bytes exceed the configured byte budget.",
        "# TYPE ecommerce_compliance_audit_retention_over_budget gauge",
        f"ecommerce_compliance_audit_retention_over_budget {int(bool(audit_status.get('retention_over_budget', False)))}",
        "# HELP ecommerce_compliance_audit_retention_over_age Whether the newest archived segment exceeds the configured age limit.",
        "# TYPE ecommerce_compliance_audit_retention_over_age gauge",
        f"ecommerce_compliance_audit_retention_over_age {int(bool(audit_status.get('retention_over_age', False)))}",
        "# HELP ecommerce_compliance_audit_retention_pruned_segments_total Archived audit segments pruned by this process.",
        "# TYPE ecommerce_compliance_audit_retention_pruned_segments_total counter",
        f"ecommerce_compliance_audit_retention_pruned_segments_total {int(audit_status.get('retention_pruned_segments', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_retention_pruned_bytes_total Archived audit segment bytes pruned by this process.",
        "# TYPE ecommerce_compliance_audit_retention_pruned_bytes_total counter",
        f"ecommerce_compliance_audit_retention_pruned_bytes_total {int(audit_status.get('retention_pruned_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_startup_retention_checked Whether startup retention reconciliation ran.",
        "# TYPE ecommerce_compliance_audit_startup_retention_checked gauge",
        f"ecommerce_compliance_audit_startup_retention_checked {int(bool(audit_status.get('startup_retention_checked', False)))}",
        "# HELP ecommerce_compliance_audit_startup_retention_pruned_segments Archived segments pruned during startup reconciliation.",
        "# TYPE ecommerce_compliance_audit_startup_retention_pruned_segments gauge",
        f"ecommerce_compliance_audit_startup_retention_pruned_segments {int(audit_status.get('startup_retention_pruned_segments', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_startup_retention_pruned_bytes Archived segment bytes pruned during startup reconciliation.",
        "# TYPE ecommerce_compliance_audit_startup_retention_pruned_bytes gauge",
        f"ecommerce_compliance_audit_startup_retention_pruned_bytes {int(audit_status.get('startup_retention_pruned_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_startup_retention_manifest_updated Whether startup reconciliation rewrote or upgraded the retention manifest.",
        "# TYPE ecommerce_compliance_audit_startup_retention_manifest_updated gauge",
        f"ecommerce_compliance_audit_startup_retention_manifest_updated {int(bool(audit_status.get('startup_retention_manifest_updated', False)))}",
        "# HELP ecommerce_compliance_audit_manual_retention_checked Whether a manual runtime retention reconciliation has run.",
        "# TYPE ecommerce_compliance_audit_manual_retention_checked gauge",
        f"ecommerce_compliance_audit_manual_retention_checked {int(bool(audit_status.get('manual_retention_checked', False)))}",
        "# HELP ecommerce_compliance_audit_manual_retention_pruned_segments Archived segments pruned during the last manual retention reconciliation.",
        "# TYPE ecommerce_compliance_audit_manual_retention_pruned_segments gauge",
        f"ecommerce_compliance_audit_manual_retention_pruned_segments {int(audit_status.get('manual_retention_pruned_segments', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_manual_retention_pruned_bytes Archived segment bytes pruned during the last manual retention reconciliation.",
        "# TYPE ecommerce_compliance_audit_manual_retention_pruned_bytes gauge",
        f"ecommerce_compliance_audit_manual_retention_pruned_bytes {int(audit_status.get('manual_retention_pruned_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_manual_retention_manifest_updated Whether the last manual retention reconciliation rewrote the retention manifest.",
        "# TYPE ecommerce_compliance_audit_manual_retention_manifest_updated gauge",
        f"ecommerce_compliance_audit_manual_retention_manifest_updated {int(bool(audit_status.get('manual_retention_manifest_updated', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_enabled Whether periodic automatic audit retention reconciliation is configured.",
        "# TYPE ecommerce_compliance_audit_auto_retention_enabled gauge",
        f"ecommerce_compliance_audit_auto_retention_enabled {int(bool(audit_status.get('auto_retention_enabled', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_interval_seconds Configured automatic audit retention reconciliation interval in seconds (0 disables).",
        "# TYPE ecommerce_compliance_audit_auto_retention_interval_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_interval_seconds {int(audit_status.get('auto_retention_interval_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_scheduler_running Whether the automatic retention scheduler thread is currently running.",
        "# TYPE ecommerce_compliance_audit_auto_retention_scheduler_running gauge",
        f"ecommerce_compliance_audit_auto_retention_scheduler_running {int(bool(audit_status.get('auto_retention_scheduler_running', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_scheduler_degraded Whether the automatic retention scheduler is expected but stopped or overdue.",
        "# TYPE ecommerce_compliance_audit_auto_retention_scheduler_degraded gauge",
        f"ecommerce_compliance_audit_auto_retention_scheduler_degraded {int(bool(audit_status.get('auto_retention_scheduler_degraded', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_overdue Whether the next automatic retention cycle is overdue beyond the configured grace period.",
        "# TYPE ecommerce_compliance_audit_auto_retention_overdue gauge",
        f"ecommerce_compliance_audit_auto_retention_overdue {int(bool(audit_status.get('auto_retention_overdue', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_overdue_grace_seconds Configured grace period after the scheduled deadline before the scheduler is considered overdue.",
        "# TYPE ecommerce_compliance_audit_auto_retention_overdue_grace_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_overdue_grace_seconds {int(audit_status.get('auto_retention_overdue_grace_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_duration_seconds Duration of the most recent automatic retention reconciliation cycle in seconds (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_duration_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_duration_seconds {float(audit_status.get('auto_retention_last_duration_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_jitter_seconds Configured maximum random jitter seconds added to automatic retention scheduler waits (0 disables).",
        "# TYPE ecommerce_compliance_audit_auto_retention_jitter_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_jitter_seconds {int(audit_status.get('auto_retention_jitter_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_backoff_max_seconds Configured maximum exponential backoff delay in seconds after consecutive automatic retention failures (0 disables).",
        "# TYPE ecommerce_compliance_audit_auto_retention_backoff_max_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_backoff_max_seconds {int(audit_status.get('auto_retention_backoff_max_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_next_delay_seconds Scheduled wait duration before the next automatic retention cycle in seconds (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_next_delay_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_next_delay_seconds {float(audit_status.get('auto_retention_next_delay_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_jitter_seconds Random jitter seconds applied to the most recent automatic retention scheduler wait (0 if none or disabled).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_jitter_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_jitter_seconds {float(audit_status.get('auto_retention_last_jitter_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_backoff_active Whether the currently scheduled automatic retention wait uses failure backoff.",
        "# TYPE ecommerce_compliance_audit_auto_retention_backoff_active gauge",
        f"ecommerce_compliance_audit_auto_retention_backoff_active {int(bool(audit_status.get('auto_retention_backoff_active', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_history_size Configured maximum number of recent automatic retention runs kept in memory (0 disables history).",
        "# TYPE ecommerce_compliance_audit_auto_retention_history_size gauge",
        f"ecommerce_compliance_audit_auto_retention_history_size {int(audit_status.get('auto_retention_history_size', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_history_entries Number of automatic retention run history entries currently buffered in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_history_entries gauge",
        f"ecommerce_compliance_audit_auto_retention_history_entries {len(audit_status.get('auto_retention_recent_runs') or [])}",
        "# HELP ecommerce_compliance_audit_auto_retention_recoveries_total Automatic retention recoveries after one or more consecutive failures in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_recoveries_total counter",
        f"ecommerce_compliance_audit_auto_retention_recoveries_total {int(audit_status.get('auto_retention_recoveries', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_paused Whether the automatic retention scheduler is currently paused at runtime.",
        "# TYPE ecommerce_compliance_audit_auto_retention_paused gauge",
        f"ecommerce_compliance_audit_auto_retention_paused {int(bool(audit_status.get('auto_retention_paused', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_pauses_total Runtime pauses of the automatic retention scheduler in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_pauses_total counter",
        f"ecommerce_compliance_audit_auto_retention_pauses_total {int(audit_status.get('auto_retention_pauses', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_resumes_total Runtime resumes of the automatic retention scheduler in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_resumes_total counter",
        f"ecommerce_compliance_audit_auto_retention_resumes_total {int(audit_status.get('auto_retention_resumes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_shared Whether pause/resume control state is shared through a persisted control file.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_shared gauge",
        f"ecommerce_compliance_audit_auto_retention_control_shared {int(bool(audit_status.get('auto_retention_control_shared', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_sequence Last shared pause/resume control state sequence applied by this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_sequence gauge",
        f"ecommerce_compliance_audit_auto_retention_control_sequence {int(audit_status.get('auto_retention_control_sequence', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_sync_errors_total Failed shared pause/resume control state sync attempts in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_sync_errors_total counter",
        f"ecommerce_compliance_audit_auto_retention_control_sync_errors_total {int(audit_status.get('auto_retention_control_sync_errors', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_signature_required Whether shared pause/resume control state requires an Ed25519 signature.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_signature_required gauge",
        f"ecommerce_compliance_audit_auto_retention_control_signature_required {int(bool(audit_status.get('auto_retention_control_signature_required', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_signed Whether the last verified shared pause/resume control state carried a valid Ed25519 signature.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_signed gauge",
        f"ecommerce_compliance_audit_auto_retention_control_signed {int(bool(audit_status.get('auto_retention_control_signed', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_anchor_configured Whether shared pause/resume control state has an append-only monotonic anchor chain configured.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_anchor_configured gauge",
        f"ecommerce_compliance_audit_auto_retention_control_anchor_configured {int(bool(audit_status.get('auto_retention_control_anchor_configured', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_anchor_sequence Last verified shared pause/resume control state monotonic anchor sequence.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_anchor_sequence gauge",
        f"ecommerce_compliance_audit_auto_retention_control_anchor_sequence {int(audit_status.get('auto_retention_control_anchor_sequence', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_anchor_entries Number of verified entries in the shared pause/resume control state monotonic anchor chain.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_anchor_entries gauge",
        f"ecommerce_compliance_audit_auto_retention_control_anchor_entries {int(audit_status.get('auto_retention_control_anchor_entries', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_configured Whether shared pause/resume control state has an external monotonic witness configured.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_configured gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_configured {int(bool(audit_status.get('auto_retention_control_witness_configured', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_sequence Last verified shared pause/resume control state witness sequence.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_sequence gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_sequence {int(audit_status.get('auto_retention_control_witness_sequence', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_entries Number of verified entries in the shared pause/resume control state external witness.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_entries gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_entries {int(audit_status.get('auto_retention_control_witness_entries', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_pin_configured Whether shared pause/resume control state has a read-only external witness pin configured.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_pin_configured gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_pin_configured {int(bool(audit_status.get('auto_retention_control_witness_pin_configured', False)))}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence Control sequence pinned by the read-only external witness checkpoint.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence {int(audit_status.get('auto_retention_control_witness_pin_sequence', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_pin_entries History entry count pinned by the read-only external witness checkpoint.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_pin_entries gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_pin_entries {int(audit_status.get('auto_retention_control_witness_pin_entries', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries Number of verified control anchor entries newer than the read-only external witness pin checkpoint.",
        "# TYPE ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries gauge",
        f"ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries {int(audit_status.get('auto_retention_control_witness_pin_lag_entries', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_lock_timeout_seconds Configured maximum seconds the automatic retention scheduler waits for the audit lock before timing out (0 disables).",
        "# TYPE ecommerce_compliance_audit_auto_retention_lock_timeout_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_lock_timeout_seconds {int(audit_status.get('auto_retention_lock_timeout_seconds', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_lock_timeouts_total Automatic retention cycles that timed out waiting for the audit lock.",
        "# TYPE ecommerce_compliance_audit_auto_retention_lock_timeouts_total counter",
        f"ecommerce_compliance_audit_auto_retention_lock_timeouts_total {int(audit_status.get('auto_retention_lock_timeouts', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds Seconds spent waiting for audit locks in the most recent automatic retention cycle (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds {float(audit_status.get('auto_retention_last_lock_wait_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds Seconds spent waiting for the in-process crypto lock in the most recent automatic retention cycle (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds {float(audit_status.get('auto_retention_last_crypto_lock_wait_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds Seconds spent waiting for the in-process audit instance lock in the most recent automatic retention cycle (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds {float(audit_status.get('auto_retention_last_instance_lock_wait_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds Seconds spent waiting for the cross-process audit .lock file lock in the most recent automatic retention cycle (0 if none).",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds gauge",
        f"ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds {float(audit_status.get('auto_retention_last_file_lock_wait_seconds') or 0.0):.6f}",
        "# HELP ecommerce_compliance_audit_auto_retention_runs_total Automatic audit retention reconciliation attempts in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_runs_total counter",
        f"ecommerce_compliance_audit_auto_retention_runs_total {int(audit_status.get('auto_retention_runs', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_failures_total Failed automatic audit retention reconciliation attempts in this process.",
        "# TYPE ecommerce_compliance_audit_auto_retention_failures_total counter",
        f"ecommerce_compliance_audit_auto_retention_failures_total {int(audit_status.get('auto_retention_failures', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_consecutive_failures Consecutive automatic audit retention reconciliation failures.",
        "# TYPE ecommerce_compliance_audit_auto_retention_consecutive_failures gauge",
        f"ecommerce_compliance_audit_auto_retention_consecutive_failures {int(audit_status.get('auto_retention_consecutive_failures', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_pruned_segments Archived segments pruned during the last automatic retention reconciliation.",
        "# TYPE ecommerce_compliance_audit_auto_retention_pruned_segments gauge",
        f"ecommerce_compliance_audit_auto_retention_pruned_segments {int(audit_status.get('auto_retention_pruned_segments', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_pruned_bytes Archived segment bytes pruned during the last automatic retention reconciliation.",
        "# TYPE ecommerce_compliance_audit_auto_retention_pruned_bytes gauge",
        f"ecommerce_compliance_audit_auto_retention_pruned_bytes {int(audit_status.get('auto_retention_pruned_bytes', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_manifest_updates_total Automatic reconciliations that rewrote or upgraded the retention manifest.",
        "# TYPE ecommerce_compliance_audit_auto_retention_manifest_updates_total counter",
        f"ecommerce_compliance_audit_auto_retention_manifest_updates_total {int(audit_status.get('auto_retention_manifest_updates', 0) or 0)}",
        "# HELP ecommerce_compliance_audit_auto_retention_last_manifest_updated Whether the last automatic reconciliation rewrote the retention manifest.",
        "# TYPE ecommerce_compliance_audit_auto_retention_last_manifest_updated gauge",
        f"ecommerce_compliance_audit_auto_retention_last_manifest_updated {int(bool(audit_status.get('auto_retention_manifest_updated', False)))}",
        "# HELP ecommerce_compliance_audit_records_written_total Audit records appended by this process.",
        "# TYPE ecommerce_compliance_audit_records_written_total counter",
        f"ecommerce_compliance_audit_records_written_total {int(audit_status['records_written'])}",
        "# HELP ecommerce_compliance_audit_write_failures_total Audit append failures in this process.",
        "# TYPE ecommerce_compliance_audit_write_failures_total counter",
        f"ecommerce_compliance_audit_write_failures_total {int(audit_status['write_failures'])}",
        "# HELP ecommerce_compliance_audit_anchor_writes_total Successful anchor updates in this process.",
        "# TYPE ecommerce_compliance_audit_anchor_writes_total counter",
        f"ecommerce_compliance_audit_anchor_writes_total {int(audit_status['anchor_writes'])}",
        "# HELP ecommerce_compliance_audit_anchor_failures_total Anchor update failures in this process.",
        "# TYPE ecommerce_compliance_audit_anchor_failures_total counter",
        f"ecommerce_compliance_audit_anchor_failures_total {int(audit_status['anchor_failures'])}",
        "# HELP ecommerce_compliance_audit_consecutive_failures Consecutive audit write or anchor failures.",
        "# TYPE ecommerce_compliance_audit_consecutive_failures gauge",
        f"ecommerce_compliance_audit_consecutive_failures {int(audit_status['consecutive_failures'])}",
        "# HELP ecommerce_compliance_rate_limit_backend_info Configured rate limit backend.",
        "# TYPE ecommerce_compliance_rate_limit_backend_info gauge",
        f'ecommerce_compliance_rate_limit_backend_info{{backend="{rate_limit_status.get("backend", "unknown")}"}} 1',
        "# HELP ecommerce_compliance_rate_limit_healthy Whether the rate limit store is healthy.",
        "# TYPE ecommerce_compliance_rate_limit_healthy gauge",
        f"ecommerce_compliance_rate_limit_healthy {int(bool(rate_limit_status.get('healthy', True)))}",
        "# HELP ecommerce_compliance_rate_limit_rejections_total HTTP requests rejected by rate limiting.",
        "# TYPE ecommerce_compliance_rate_limit_rejections_total counter",
        f"ecommerce_compliance_rate_limit_rejections_total {int(snapshot['rate_limit_rejections_total'])}",
        "# HELP ecommerce_compliance_rate_limit_store_errors_total Rate limit store errors (requests failed closed with 503).",
        "# TYPE ecommerce_compliance_rate_limit_store_errors_total counter",
        f"ecommerce_compliance_rate_limit_store_errors_total {int(snapshot['rate_limit_store_errors_total'])}",
        "# HELP ecommerce_compliance_auth_healthy Whether the API key store is healthy and has at least one active key.",
        "# TYPE ecommerce_compliance_auth_healthy gauge",
        f"ecommerce_compliance_auth_healthy {int(bool(auth_status.get('healthy', True)))}",
        "# HELP ecommerce_compliance_auth_source_info Configured API key source.",
        "# TYPE ecommerce_compliance_auth_source_info gauge",
        f'ecommerce_compliance_auth_source_info{{source="{auth_status.get("source", "none")}"}} 1',
        "# HELP ecommerce_compliance_auth_file_configured Whether API_KEYS_FILE hot reload is configured.",
        "# TYPE ecommerce_compliance_auth_file_configured gauge",
        f"ecommerce_compliance_auth_file_configured {int(bool(auth_status.get('file_configured', False)))}",
        "# HELP ecommerce_compliance_auth_keys Total number of API keys loaded in the store.",
        "# TYPE ecommerce_compliance_auth_keys gauge",
        f"ecommerce_compliance_auth_keys {int(auth_status.get('keys', 0))}",
        "# HELP ecommerce_compliance_auth_active_keys Number of active (non-expired) API keys in the store.",
        "# TYPE ecommerce_compliance_auth_active_keys gauge",
        f"ecommerce_compliance_auth_active_keys {int(auth_status.get('active', 0))}",
        "# HELP ecommerce_compliance_auth_expired_keys Number of expired API keys in the store.",
        "# TYPE ecommerce_compliance_auth_expired_keys gauge",
        f"ecommerce_compliance_auth_expired_keys {int(auth_status.get('expired', 0))}",
        "# HELP ecommerce_compliance_auth_reloads_total Successful API key file reloads in this process.",
        "# TYPE ecommerce_compliance_auth_reloads_total counter",
        f"ecommerce_compliance_auth_reloads_total {int(auth_status.get('reloads', 0))}",
        "# HELP ecommerce_compliance_auth_reload_errors_total Failed API key file reloads in this process.",
        "# TYPE ecommerce_compliance_auth_reload_errors_total counter",
        f"ecommerce_compliance_auth_reload_errors_total {int(auth_status.get('reload_errors', 0))}",
        "# HELP ecommerce_compliance_auth_store_errors_total Requests failed closed with HTTP 503 because the API key store was unavailable.",
        "# TYPE ecommerce_compliance_auth_store_errors_total counter",
        f"ecommerce_compliance_auth_store_errors_total {int(snapshot['auth_store_errors_total'])}",
    ]
    return PlainTextResponse("\n".join(lines) + "\n")


def _request_id(request: Request) -> str:
    state_value = getattr(request.state, "request_id", None)
    if isinstance(state_value, str) and state_value:
        return state_value
    return sanitize_request_id(request.headers.get("x-request-id"))


def _hash_texts(texts: list[str]) -> str:
    return hash_texts(texts)


def _audit_check(
    request: Request,
    *,
    endpoint: str,
    texts: list[str],
    data: dict[str, Any] | None,
    code: int,
    options: CheckOptions,
    started: float,
) -> bool:
    """记录检测审计事件并返回是否成功；只保存文本摘要，不落原文。"""
    audit: AuditLog | None = getattr(request.app.state, "audit", None)
    if audit is None or (not audit.enabled and audit.path is None and not audit.fail_closed):
        return True
    entry = getattr(request.state, "api_key", None)
    ruleset = request.app.state.engine.ruleset
    risk_level = data.get("risk_level") if isinstance(data, dict) else None
    if endpoint == "batch":
        hit_count = data.get("total_hits") if isinstance(data, dict) else None
    else:
        hit_count = data.get("hit_count") if isinstance(data, dict) else None
    return audit.record(
        {
            "ts": utc_now(),
            "request_id": _request_id(request),
            "tenant": entry.tenant if entry is not None else "anonymous",
            "key_id": entry.key_id if entry is not None else None,
            "role": entry.role if entry is not None else "anonymous",
            "client_ip": request.client.host if request.client else "unknown",
            "transport": "http",
            "endpoint": endpoint,
            "status": 200,
            "code": code,
            "risk_level": risk_level,
            "hit_count": hit_count,
            "rule_version": ruleset.version,
            "industry": options.industry,
            "platform": options.platform,
            "text_count": len(texts),
            "text_length": sum(len(text) for text in texts),
            "text_sha256": _hash_texts(texts),
            "latency_ms": round((time.perf_counter() - started) * 1000, 3),
        }
    )


def _audit_rejection(request: Request, recorded: bool) -> JSONResponse | None:
    """失败关闭模式下，审计写入失败时拒绝返回检测成功结果。"""
    audit: AuditLog | None = getattr(request.app.state, "audit", None)
    if not recorded and audit is not None and audit.fail_closed:
        return error_response(1006, "audit unavailable", status_code=503)
    return None


@app.post("/api/v1/ecommerce/compliance/check")
async def check(payload: CheckRequest, request: Request) -> Any:
    covered_at = time.perf_counter()
    text = payload.text
    max_length: int = request.app.state.max_text_length
    options = payload.options or CheckOptions()

    try:
        validate_text(text, max_length)
        data = request.app.state.engine.check(
            text,
            return_suggestion=options.return_suggestion,
            industry=options.industry,
            platform=options.platform,
        )
    except CheckInputError as exc:
        _audit_check(
            request, endpoint="check", texts=[text], data=None, code=1001,
            options=options, started=covered_at,
        )
        return error_response(1001, str(exc))
    except ValueError as exc:
        _audit_check(
            request, endpoint="check", texts=[text], data=None, code=1002,
            options=options, started=covered_at,
        )
        return error_response(1002, str(exc))
    recorded = _audit_check(
        request, endpoint="check", texts=[text], data=data, code=0,
        options=options, started=covered_at,
    )
    rejected = _audit_rejection(request, recorded)
    if rejected is not None:
        return rejected
    return {"code": 0, "msg": "success", "data": data}


@app.post("/api/v1/ecommerce/compliance/check/batch")
async def check_batch(payload: BatchCheckRequest, request: Request) -> Any:
    covered_at = time.perf_counter()
    options = payload.options or CheckOptions()
    try:
        data = build_batch_result(
            request.app.state.engine,
            payload.texts,
            max_length=request.app.state.max_text_length,
            max_batch=request.app.state.max_batch_size,
            return_suggestion=options.return_suggestion,
            industry=options.industry,
            platform=options.platform,
        )
    except CheckInputError as exc:
        _audit_check(
            request, endpoint="batch", texts=payload.texts, data=None, code=1001,
            options=options, started=covered_at,
        )
        return error_response(1001, str(exc))
    except ValueError as exc:
        _audit_check(
            request, endpoint="batch", texts=payload.texts, data=None, code=1002,
            options=options, started=covered_at,
        )
        return error_response(1002, str(exc))
    recorded = _audit_check(
        request, endpoint="batch", texts=payload.texts, data=data, code=0,
        options=options, started=covered_at,
    )
    rejected = _audit_rejection(request, recorded)
    if rejected is not None:
        return rejected
    return {"code": 0, "msg": "success", "data": data}


@app.get("/api/v1/ecommerce/rules")
async def get_rules(request: Request) -> dict[str, Any]:
    return {
        "code": 0,
        "msg": "success",
        "data": rules_summary(request.app.state.engine.ruleset),
    }


@app.get("/api/v1/audit/status")
async def audit_status(request: Request) -> Any:
    """返回当前进程审计运行时状态与写入计数；多租户模式下仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    return {
        "code": 0,
        "msg": "success",
        "data": audit.status(),
    }


@app.get("/api/v1/audit/summary")
async def audit_summary(
    request: Request,
    hours: int = Query(default=24, ge=1, le=168),
    tenant: str | None = Query(default=None, max_length=64),
) -> Any:
    audit: AuditLog = request.app.state.audit
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        if tenant not in (None, "", "all") and tenant != entry.tenant:
            return error_response(1005, "forbidden", status_code=403)
        scoped_tenant: str | None = entry.tenant
    else:
        scoped_tenant = None if tenant in (None, "", "all") else tenant
    return {
        "code": 0,
        "msg": "success",
        "data": audit.summary(hours=hours, tenant=scoped_tenant),
    }


@app.get("/api/v1/audit/entries")
async def audit_entries(
    request: Request,
    hours: int = Query(default=24, ge=1, le=720),
    tenant: str | None = Query(default=None, max_length=64),
    endpoint: str | None = Query(default=None, max_length=64),
    risk_level: str | None = Query(default=None, max_length=32),
    status: int | None = Query(default=None, ge=0, le=999),
    request_id: str | None = Query(default=None, max_length=64),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=50, ge=1, le=200),
) -> Any:
    """分页检索审计明细（最新在前）；tenant 角色仅可查看本租户记录。"""
    audit: AuditLog = request.app.state.audit
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        if tenant not in (None, "", "all") and tenant != entry.tenant:
            return error_response(1005, "forbidden", status_code=403)
        scoped_tenant: str | None = entry.tenant
    else:
        scoped_tenant = None if tenant in (None, "", "all") else tenant
    return {
        "code": 0,
        "msg": "success",
        "data": audit.query(
            hours=hours,
            tenant=scoped_tenant,
            endpoint=endpoint or None,
            risk_level=risk_level or None,
            status=status,
            request_id=request_id or None,
            offset=offset,
            limit=limit,
        ),
    }


@app.get("/api/v1/audit/verify")
async def audit_verify(request: Request) -> Any:
    """校验审计日志哈希链完整性；多租户模式下仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    return {
        "code": 0,
        "msg": "success",
        "data": audit.verify(),
    }


@app.get("/api/v1/audit/retention/plan")
async def audit_retention_plan(
    request: Request,
    segments: int | None = Query(default=None, ge=0),
    max_bytes: int | None = Query(default=None, ge=0),
    max_age_seconds: int | None = Query(default=None, ge=0),
) -> Any:
    """只读预览当前或候选审计保留策略的保留/清理计划；多租户模式下仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    try:
        data = audit.retention_plan(
            segments=segments,
            max_bytes=max_bytes,
            max_age_seconds=max_age_seconds,
        )
    except ValueError as exc:
        return error_response(1002, str(exc))
    return {
        "code": 0,
        "msg": "success",
        "data": data,
    }


@app.post("/api/v1/audit/retention/reconcile")
async def audit_retention_reconcile(request: Request) -> Any:
    """按当前配置执行运行时保留对账；多租户模式下仅 admin 可调用，不写审计记录。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    try:
        data = audit.reconcile_retention()
    except AuditRetentionError as exc:
        return error_response(1010, str(exc), status_code=503)
    return {
        "code": 0,
        "msg": "success",
        "data": data,
    }


@app.post("/api/v1/audit/retention/auto/pause")
async def audit_retention_auto_pause(request: Request) -> Any:
    """暂停运行中的自动审计保留调度；多租户模式下仅 admin 可调用，不写审计记录。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    try:
        data = audit.pause_auto_retention_scheduler()
    except AuditRetentionError as exc:
        return error_response(1010, str(exc), status_code=503)
    if data.get("available") is not True:
        return error_response(
            1011,
            str(data.get("reason") or "automatic retention scheduler unavailable"),
            status_code=409,
        )
    return {
        "code": 0,
        "msg": "success",
        "data": data,
    }


@app.post("/api/v1/audit/retention/auto/resume")
async def audit_retention_auto_resume(request: Request) -> Any:
    """恢复已暂停的自动审计保留调度；多租户模式下仅 admin 可调用，不写审计记录。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    try:
        data = audit.resume_auto_retention_scheduler()
    except AuditRetentionError as exc:
        return error_response(1010, str(exc), status_code=503)
    if data.get("available") is not True:
        return error_response(
            1011,
            str(data.get("reason") or "automatic retention scheduler unavailable"),
            status_code=409,
        )
    return {
        "code": 0,
        "msg": "success",
        "data": data,
    }


@app.get("/api/v1/audit/export")
async def audit_export(request: Request) -> Any:
    """导出完整审计证据包（含带签名 manifest 与全部条目）；多租户模式下仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    actor = entry.tenant if entry is not None else "anonymous"
    return {
        "code": 0,
        "msg": "success",
        "data": audit.export_bundle(generated_by=actor),
    }


@app.get("/api/v1/audit/export/stream")
async def audit_export_stream(request: Request) -> Any:
    """流式导出审计证据包（NDJSON）：内存不随条目总量增长；多租户模式下仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    actor = entry.tenant if entry is not None else "anonymous"
    fd, raw_path = tempfile.mkstemp(prefix="frame-audit-export-", suffix=".ndjson")
    os.close(fd)
    path = Path(raw_path)

    def cleanup() -> None:
        try:
            path.unlink()
        except OSError:
            pass

    try:
        audit.spool_export_stream(path, generated_by=actor)
    except AuditExportStreamError as exc:
        cleanup()
        logger.warning("audit export stream failed: %s", exc)
        return error_response(5000, "internal server error", status_code=500)
    except Exception:
        cleanup()
        logger.exception("audit export stream failed unexpectedly")
        return error_response(5000, "internal server error", status_code=500)

    def iterate() -> Any:
        try:
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(64 * 1024)
                    if not chunk:
                        break
                    yield chunk
        finally:
            cleanup()

    return StreamingResponse(
        iterate(),
        media_type="application/x-ndjson",
        headers={
            "Cache-Control": "no-store",
            "X-Audit-Stream-Version": "1",
            "Content-Disposition": 'attachment; filename="audit-export.ndjson"',
        },
        background=BackgroundTask(cleanup),
    )


@app.get("/api/v1/audit/checkpoint")
async def audit_checkpoint(request: Request) -> Any:
    """导出紧凑的审计链头检查点（带签名，供外部留存并离线防完整回滚）；仅 admin 可调用。"""
    entry = getattr(request.state, "api_key", None)
    if entry is not None and entry.role != "admin":
        return error_response(1005, "forbidden", status_code=403)
    audit: AuditLog = request.app.state.audit
    actor = entry.tenant if entry is not None else "anonymous"
    return {
        "code": 0,
        "msg": "success",
        "data": audit.export_checkpoint(generated_by=actor),
    }