"""MCP 服务：把合规检测能力暴露为 MCP 工具（默认 stdio）。

HTTP 传输下支持可选的 `X-API-Key` 多租户鉴权、独立限流与统一 JSONL 审计；
默认不强制鉴权，保持现有 Dify / 本地 stdio 调用兼容。
"""

from __future__ import annotations

import json
import logging
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from starlette.types import ASGIApp, Receive, Scope, Send

from . import __version__
from .audit import AuditLog, hash_texts, sanitize_request_id, utc_now
from .auth import ApiKeyStore, AuthStoreError
from .engine import ComplianceEngine, load_rules
from .ratelimit import (
    RateLimiterPool,
    RateLimitStoreError,
    SqliteRateLimiterPool,
    create_rate_limiter_pool,
)
from .service import CheckInputError, build_batch_result, rules_summary, validate_text

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "ecommerce_rules.json"
logger = logging.getLogger("ecommerce_compliance.mcp")

_engine: ComplianceEngine | None = None
_store: ApiKeyStore | None = None
_audit: AuditLog | None = None
_limiters: RateLimiterPool | SqliteRateLimiterPool | None = None
_state_lock = threading.Lock()


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def get_engine() -> ComplianceEngine:
    """进程内复用同一份规则，避免每次调用都读盘。"""
    global _engine
    if _engine is None:
        rules_path = Path(os.getenv("RULES_PATH", str(DEFAULT_RULES_PATH)))
        _engine = ComplianceEngine(load_rules(rules_path))
    return _engine


def _get_store() -> ApiKeyStore:
    global _store
    if _store is None:
        with _state_lock:
            if _store is None:
                _store = ApiKeyStore.from_env()
    return _store


def _get_audit() -> AuditLog:
    global _audit
    if _audit is None:
        with _state_lock:
            if _audit is None:
                _audit = AuditLog(os.getenv("AUDIT_LOG_PATH", "").strip())
    return _audit


def _get_limiters() -> RateLimiterPool | SqliteRateLimiterPool:
    global _limiters
    if _limiters is None:
        with _state_lock:
            if _limiters is None:
                _limiters = create_rate_limiter_pool(
                    _env_int("MCP_RATE_LIMIT_PER_MINUTE", 0)
                )
    return _limiters


def _reset_runtime_state() -> None:
    """供测试重置进程内缓存；生产进程只在启动时初始化一次。"""
    global _engine, _store, _audit, _limiters
    with _state_lock:
        if _limiters is not None:
            close = getattr(_limiters, "close", None)
            if callable(close):
                close()
        if _audit is not None:
            _audit.stop_auto_retention_scheduler()
        _engine = None
        _store = None
        _audit = None
        _limiters = None


def _validate_production_config() -> None:
    app_env = (os.getenv("APP_ENV", "development") or "development").strip().lower()
    if app_env not in ("production", "prod"):
        return
    errors: list[str] = []
    key_store = _get_store()
    if not key_store.enabled:
        errors.append("API_KEY, API_KEYS or API_KEYS_FILE is required")
    else:
        key_store_health = key_store.health()
        if not bool(key_store_health.get("healthy", True)):
            if (
                int(key_store_health.get("active", 1)) == 0
                and int(key_store_health.get("expired", 0)) > 0
            ):
                errors.append("API key store has no active (non-expired) keys")
            else:
                errors.append("API key store is unhealthy")
    if not _env_bool("MCP_AUTH_REQUIRED", False):
        errors.append("MCP_AUTH_REQUIRED must be 1")
    audit = _get_audit()
    if audit.path is None or not audit.enabled:
        errors.append("AUDIT_LOG_PATH is required and must be writable")
    else:
        if not audit.fail_closed:
            errors.append("AUDIT_FAIL_CLOSED must be 1")
        if audit.max_bytes <= 0:
            errors.append("AUDIT_MAX_BYTES must be greater than 0")
        if audit.min_free_bytes <= 0:
            errors.append("AUDIT_MIN_FREE_BYTES must be greater than 0")
        if not audit.verify_on_start:
            errors.append("AUDIT_VERIFY_ON_START must be 1")
        if not audit.fsync:
            errors.append("AUDIT_FSYNC must be 1")
        if audit.retention_error:
            errors.append(f"audit retention error: {audit.retention_error}")
        if audit.last_error:
            errors.append(f"audit runtime error: {audit.last_error}")
    limiters = _get_limiters()
    health_fn = getattr(limiters, "health", None)
    if callable(health_fn) and not bool(health_fn().get("healthy", True)):
        errors.append("rate limit store is unhealthy")
    if errors:
        message = "invalid production MCP configuration: " + "; ".join(errors)
        logger.error(message)
        raise RuntimeError(message)


def _initialize_runtime() -> None:
    _get_store()
    audit = _get_audit()
    audit.run_startup_verification()
    audit.run_startup_storage_check()
    audit.run_startup_retention()
    _get_limiters()
    _validate_production_config()
    audit.start_auto_retention_scheduler()


def _max_text_length() -> int:
    return _env_int("MAX_TEXT_LENGTH", 5000)


def _max_batch_size() -> int:
    return _env_int("MAX_BATCH_SIZE", 50)


mcp = FastMCP(
    "ecommerce-compliance",
    instructions=(
        "电商直播话术合规校验。用于直播脚本、商品文案、短视频口播稿发布前的风险预审，"
        "规则库 v1.7 覆盖绝对化用语、虚假宣传、医疗功效、迷信功效、站外导流、诱导互动、"
        "价格与资质举证、翡翠/化妆品/食品行业专项等 24 类违规。"
        "检测为确定性关键词与正则匹配，不调用大模型；命中结果包含原文位置与改写建议。"
    ),
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=_env_int("MCP_PORT", 8001),
    max_request_body_size=_env_int("MAX_REQUEST_BYTES", 1024 * 1024),
)


@dataclass
class _McpCallContext:
    started: float
    endpoint: str
    texts: list[str]
    industry: str
    platform: str
    request_id: str
    tenant: str
    key_id: str | None
    role: str
    client_ip: str
    transport: str


def _current_http_request() -> Any | None:
    """从 FastMCP 当前调用上下文取 Starlette Request；stdio 下返回 None。"""
    try:
        request_context = mcp.get_context().request_context
        if request_context is None:
            return None
        request = getattr(request_context, "request", None)
        if request is None or not hasattr(request, "headers"):
            return None
        return request
    except Exception:
        return None


def _headers(request: Any | None) -> dict[str, str]:
    if request is None:
        return {}
    headers = getattr(request, "headers", None)
    if headers is None:
        return {}
    return {str(key).lower(): str(value) for key, value in headers.items()}


def _record_audit(
    ctx: _McpCallContext,
    *,
    data: dict[str, Any] | None = None,
    code: int = 0,
    status: int = 200,
    error: str | None = None,
) -> bool:
    """记录 MCP 工具调用审计并返回是否成功；只写文本摘要，不落原文与明文密钥。"""
    audit = _get_audit()
    if not audit.enabled and audit.path is None and not audit.fail_closed:
        return True
    risk_level = data.get("risk_level") if isinstance(data, dict) else None
    if ctx.endpoint == "mcp:batch":
        hit_count = data.get("total_hits") if isinstance(data, dict) else None
    else:
        hit_count = data.get("hit_count") if isinstance(data, dict) else None
    entry: dict[str, Any] = {
        "ts": utc_now(),
        "request_id": ctx.request_id,
        "tenant": ctx.tenant,
        "key_id": ctx.key_id,
        "role": ctx.role,
        "client_ip": ctx.client_ip,
        "transport": ctx.transport,
        "endpoint": ctx.endpoint,
        "status": status,
        "code": code,
        "risk_level": risk_level,
        "hit_count": hit_count,
        "rule_version": get_engine().ruleset.version,
        "industry": ctx.industry,
        "platform": ctx.platform,
        "text_count": len(ctx.texts),
        "text_length": sum(len(text) for text in ctx.texts),
        "text_sha256": hash_texts(ctx.texts),
        "latency_ms": round((time.perf_counter() - ctx.started) * 1000, 3),
    }
    if error:
        entry["error"] = error[:200]
    return audit.record(entry)


def _enforce_audit_fail_closed(recorded: bool) -> None:
    """失败关闭模式下，审计写入失败时拒绝返回 MCP 工具成功结果。"""
    if not recorded and _get_audit().fail_closed:
        raise RuntimeError("audit unavailable")


def _begin_call(
    endpoint: str,
    texts: list[str],
    industry: str,
    platform: str,
) -> _McpCallContext:
    """执行 MCP 可选鉴权、租户/IP 限流，返回本次调用上下文。"""
    started = time.perf_counter()
    request = _current_http_request()
    headers = _headers(request)
    transport = "http" if request is not None else "stdio"
    client = getattr(request, "client", None)
    client_ip = getattr(client, "host", None) or ("unknown" if transport == "http" else "stdio")
    request_id = sanitize_request_id(headers.get("x-request-id"))

    store = _get_store()
    required = _env_bool("MCP_AUTH_REQUIRED", False)
    presented = headers.get("x-api-key", "").strip()
    entry = None

    def anonymous_context() -> _McpCallContext:
        return _McpCallContext(
            started=started,
            endpoint=endpoint,
            texts=texts,
            industry=industry,
            platform=platform,
            request_id=request_id,
            tenant="mcp-anonymous",
            key_id=None,
            role="anonymous",
            client_ip=client_ip,
            transport=transport,
        )

    try:
        store.ensure_available()
        if presented and store.enabled:
            entry = store.authenticate(presented)
    except AuthStoreError:
        logger.error("mcp api key store unavailable")
        ctx = anonymous_context()
        _record_audit(ctx, code=1009, status=503, error="auth store unavailable")
        raise RuntimeError("auth store unavailable") from None

    if presented and store.enabled and entry is None:
        ctx = anonymous_context()
        _record_audit(ctx, code=1004, status=401, error="unauthorized: invalid X-API-Key")
        raise PermissionError("unauthorized: invalid X-API-Key")
    if required and entry is None:
        message = "unauthorized: invalid X-API-Key" if presented else "unauthorized: X-API-Key required"
        ctx = anonymous_context()
        _record_audit(ctx, code=1004, status=401, error=message)
        raise PermissionError(message)

    if entry is not None:
        ctx = _McpCallContext(
            started=started,
            endpoint=endpoint,
            texts=texts,
            industry=industry,
            platform=platform,
            request_id=request_id,
            tenant=entry.tenant,
            key_id=entry.key_id,
            role=entry.role,
            client_ip=client_ip,
            transport=transport,
        )
        scope_key = f"mcp:tenant:{entry.tenant}"
        limit_override = entry.rate_limit
    else:
        ctx = anonymous_context()
        scope_key = f"mcp:ip:{client_ip}" if transport == "http" else "mcp:stdio"
        limit_override = None

    pool = _get_limiters()
    try:
        allowed, retry_after = pool.hit(scope_key, limit_override)
    except RateLimitStoreError:
        logger.error("mcp rate limit store unavailable")
        _record_audit(
            ctx,
            code=1008,
            status=503,
            error="rate limit unavailable",
        )
        raise RuntimeError("rate limit unavailable") from None
    if not allowed:
        _record_audit(
            ctx,
            code=1003,
            status=429,
            error=f"rate limit exceeded; retry after {retry_after}s",
        )
        raise RuntimeError(f"rate limit exceeded; retry after {retry_after}s")
    return ctx


@mcp.tool()
def check_compliance(
    text: str,
    return_suggestion: bool = True,
    industry: str = "general",
    platform: str = "douyin",
) -> dict[str, Any]:
    """检测单条电商话术的合规风险。

    Args:
        text: 待检测文本，建议不超过 5000 字。
        return_suggestion: 是否返回改写建议，默认 true。
        industry: 行业，可选 general / jadeite / cosmetics / food，默认 general。
        platform: 平台，可选 douyin / kuaishou / shipinhao / taobao，默认 douyin。

    Returns:
        包含 risk_level（high/medium/low/none）、is_compliant、hit_count、
        hit_rules（关键词、位置、法规依据）与 suggestion 的字典。
    """
    ctx = _begin_call("mcp:check", [text], industry, platform)
    try:
        validate_text(text, _max_text_length())
        data = get_engine().check(
            text,
            return_suggestion=return_suggestion,
            industry=industry,
            platform=platform,
        )
    except CheckInputError as exc:
        _record_audit(ctx, code=1001, status=400, error=str(exc))
        raise
    except ValueError as exc:
        _record_audit(ctx, code=1002, status=400, error=str(exc))
        raise
    except Exception:
        _record_audit(ctx, code=5000, status=500, error="internal error")
        raise
    recorded = _record_audit(ctx, data=data, code=0, status=200)
    _enforce_audit_fail_closed(recorded)
    return data


@mcp.tool()
def check_compliance_batch(
    texts: list[str],
    return_suggestion: bool = True,
    industry: str = "general",
    platform: str = "douyin",
) -> dict[str, Any]:
    """批量检测多段电商话术，单次最多 50 条。

    适合一次检查整份直播脚本或多条商品文案。任意一条为空或超长时整批报错，
    错误信息会带上下标（如 texts[3] is empty）。

    Args:
        texts: 待检测文本列表，顺序与返回结果一致。
        return_suggestion: 是否返回改写建议，默认 true。
        industry: 行业，可选 general / jadeite / cosmetics / food，默认 general。
        platform: 平台，可选 douyin / kuaishou / shipinhao / taobao，默认 douyin。

    Returns:
        包含 total、compliant_count、non_compliant_count、risk_level、total_hits
        与 results（每条含 index）的汇总字典。
    """
    ctx = _begin_call("mcp:batch", texts, industry, platform)
    try:
        data = build_batch_result(
            get_engine(),
            texts,
            max_length=_max_text_length(),
            max_batch=_max_batch_size(),
            return_suggestion=return_suggestion,
            industry=industry,
            platform=platform,
        )
    except CheckInputError as exc:
        _record_audit(ctx, code=1001, status=400, error=str(exc))
        raise
    except ValueError as exc:
        _record_audit(ctx, code=1002, status=400, error=str(exc))
        raise
    except Exception:
        _record_audit(ctx, code=5000, status=500, error="internal error")
        raise
    recorded = _record_audit(ctx, data=data, code=0, status=200)
    _enforce_audit_fail_closed(recorded)
    return data


@mcp.tool()
def list_compliance_rules() -> dict[str, Any]:
    """查询当前规则库版本、类目、法规依据与词条数量。"""
    ctx = _begin_call("mcp:rules", [], "", "")
    try:
        data = rules_summary(get_engine().ruleset)
    except Exception:
        _record_audit(ctx, code=5000, status=500, error="internal error")
        raise
    recorded = _record_audit(ctx, data=None, code=0, status=200)
    _enforce_audit_fail_closed(recorded)
    return data


def _apply_http_env() -> None:
    """把 MCP_HOST / MCP_PORT 映射到 FastMCP 设置。

    FastMCP 自身只读取 FASTMCP_* 前缀；这里保留本项目文档约定的
    MCP_HOST / MCP_PORT，容器和 systemd 都只依赖这一组变量。
    """
    host = os.getenv("MCP_HOST", "").strip()
    if host:
        mcp.settings.host = host

    raw_port = os.getenv("MCP_PORT", "").strip()
    if not raw_port:
        return
    try:
        port = int(raw_port)
    except ValueError as exc:
        raise ValueError("MCP_PORT must be an integer") from exc
    if not 1 <= port <= 65535:
        raise ValueError("MCP_PORT must be between 1 and 65535")
    mcp.settings.port = port


async def _send_json_response(send: Send, status: int, payload: dict[str, Any]) -> None:
    body = json.dumps(payload, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
                (b"x-content-type-options", b"nosniff"),
                (b"cache-control", b"no-store"),
            ],
        }
    )
    await send({"type": "http.response.body", "body": body})


def _mcp_probe_payload() -> tuple[
    dict[str, str], dict[str, Any], dict[str, Any], dict[str, Any]
]:
    checks = {"rules": "ok", "audit": "ok", "rate_limit": "ok", "auth": "ok"}
    try:
        get_engine()
    except Exception as exc:  # noqa: BLE001 - 探针只暴露状态，不泄露内部异常细节
        logger.warning("mcp readiness probe: rules unavailable (%s)", type(exc).__name__)
        checks["rules"] = "failed"
    audit = _get_audit()
    audit_health = audit.health()
    if not bool(audit_health.get("healthy")):
        checks["audit"] = "failed"
    rate_limit_health: dict[str, Any] = {
        "backend": "unavailable",
        "healthy": False,
        "store_errors": 0,
    }
    try:
        limiters = _get_limiters()
        health_fn = getattr(limiters, "health", None)
        if callable(health_fn):
            rate_limit_health = dict(health_fn())
        else:
            rate_limit_health = {
                "backend": str(getattr(limiters, "backend", "unknown")),
                "healthy": True,
                "store_errors": 0,
            }
    except Exception as exc:  # noqa: BLE001 - 探针失败只标记 not_ready
        logger.warning("mcp readiness probe: rate limit unavailable (%s)", type(exc).__name__)
    if not bool(rate_limit_health.get("healthy", True)):
        checks["rate_limit"] = "failed"
    auth_health: dict[str, Any] = {
        "source": "unavailable",
        "configured": False,
        "enabled": False,
        "healthy": False,
        "file_configured": False,
        "keys": 0,
        "active": 0,
        "expired": 0,
        "generation": None,
        "reloads": 0,
        "reload_errors": 0,
        "last_error": "API key store unavailable",
    }
    try:
        auth_health = dict(_get_store().health())
    except Exception as exc:  # noqa: BLE001 - 探针失败只标记 not_ready
        logger.warning("mcp readiness probe: auth unavailable (%s)", type(exc).__name__)
    if not bool(auth_health.get("healthy", True)):
        checks["auth"] = "failed"
    return checks, {
        "enabled": bool(audit_health.get("enabled")),
        "configured": bool(audit_health.get("configured")),
        "healthy": bool(audit_health.get("healthy")),
        "fail_closed": bool(audit_health.get("fail_closed")),
    }, rate_limit_health, auth_health


class _McpHttpAuthMiddleware:
    """MCP HTTP 传输层：提供无鉴权健康探针，并对 /mcp 统一校验 X-API-Key。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        if method == "GET" and path in ("/healthz", "/readyz"):
            checks, audit_summary, rate_limit_summary, auth_summary = _mcp_probe_payload()
            ready = all(value == "ok" for value in checks.values())
            if path == "/healthz":
                await _send_json_response(
                    send,
                    200,
                    {
                        "status": "ok" if ready else "degraded",
                        "service_version": __version__,
                        "transport": "streamable-http",
                        "checks": checks,
                        "audit": audit_summary,
                        "rate_limit": rate_limit_summary,
                        "auth": auth_summary,
                    },
                )
            else:
                await _send_json_response(
                    send,
                    200 if ready else 503,
                    {
                        "status": "ready" if ready else "not_ready",
                        "service_version": __version__,
                        "checks": checks,
                    },
                )
            return
        mcp_path = mcp.settings.streamable_http_path.rstrip("/") or "/mcp"
        if path != mcp_path and not path.startswith(mcp_path + "/"):
            await self.app(scope, receive, send)
            return
        headers = {
            key.lower(): value.decode("latin-1")
            for key, value in scope.get("headers", [])
        }
        presented = headers.get(b"x-api-key", "").strip()
        store = _get_store()
        required = _env_bool("MCP_AUTH_REQUIRED", False)
        try:
            store.ensure_available()
            entry = store.authenticate(presented) if store.enabled and presented else None
        except AuthStoreError:
            logger.error("mcp api key store unavailable")
            await _send_json_response(
                send,
                503,
                {
                    "jsonrpc": "2.0",
                    "error": {"code": -32010, "message": "auth store unavailable"},
                    "id": None,
                },
            )
            return
        unauthorized = (presented and store.enabled and entry is None) or (
            required and entry is None
        )
        if not unauthorized:
            await self.app(scope, receive, send)
            return
        await _send_json_response(
            send,
            401,
            {
                "jsonrpc": "2.0",
                "error": {"code": -32001, "message": "unauthorized: invalid or missing X-API-Key"},
                "id": None,
            },
        )


def main() -> None:
    _initialize_runtime()
    transport = os.getenv("MCP_TRANSPORT", "stdio").strip() or "stdio"
    if transport != "stdio":
        _apply_http_env()
    if transport == "streamable-http":
        import uvicorn

        http_app = _McpHttpAuthMiddleware(mcp.streamable_http_app())
        uvicorn.run(
            http_app,
            host=mcp.settings.host,
            port=mcp.settings.port,
            log_level=mcp.settings.log_level.lower(),
            server_header=False,
            proxy_headers=True,
            forwarded_allow_ips="*",
            limit_concurrency=_env_int("SERVER_LIMIT_CONCURRENCY", 200),
            timeout_keep_alive=_env_int("SERVER_KEEPALIVE_TIMEOUT", 5),
            timeout_graceful_shutdown=_env_int("SERVER_GRACEFUL_SHUTDOWN_TIMEOUT", 30),
        )
        return
    mcp.run(transport=transport)  # type: ignore[arg-type]


if __name__ == "__main__":
    main()