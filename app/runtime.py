"""生产运行层：请求 ID、请求体上限、安全响应头、访问日志与生产配置校验。"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .audit import sanitize_request_id
from .metrics import Metrics

access_logger = logging.getLogger("ecommerce_compliance.access")
runtime_logger = logging.getLogger("ecommerce_compliance")

DEFAULT_MAX_REQUEST_BYTES = 1024 * 1024
_CHECK_PATHS = {
    "/api/v1/ecommerce/compliance/check",
    "/api/v1/ecommerce/compliance/check/batch",
}
_BODY_METHODS = {"POST", "PUT", "PATCH"}
_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=()"),
)


def configure_logging() -> None:
    """为应用日志配置独立 handler，避免依赖 uvicorn 的日志配置。"""
    level_name = (os.getenv("LOG_LEVEL", "INFO") or "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)
    runtime_logger.setLevel(level)
    if not runtime_logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s")
        )
        runtime_logger.addHandler(handler)
        runtime_logger.propagate = False
    access_logger.setLevel(level)


def _header_value(scope: Scope, name: bytes) -> str | None:
    for key, value in scope.get("headers", []):
        if key.lower() == name:
            return value.decode("latin-1")
    return None


def _client_ip(scope: Scope) -> str:
    client = scope.get("client")
    if isinstance(client, (list, tuple)) and client:
        return str(client[0])
    return "unknown"


def _extract_tenant(scope: Scope) -> tuple[str, str]:
    state = scope.get("state") or {}
    entry = state.get("api_key")
    if entry is not None:
        return str(getattr(entry, "tenant", "anonymous")), str(getattr(entry, "role", "anonymous"))
    return "anonymous", "anonymous"


def _get_metrics(scope: Scope) -> Metrics | None:
    app = scope.get("app")
    state = getattr(app, "state", None)
    metrics = getattr(state, "metrics", None) if state is not None else None
    return metrics if isinstance(metrics, Metrics) else None


def _get_app_state(scope: Scope) -> Any:
    app = scope.get("app")
    return getattr(app, "state", None)


def _json_error_headers(length: int) -> list[tuple[bytes, bytes]]:
    return [
        (b"content-type", b"application/json"),
        (b"content-length", str(length).encode("ascii")),
    ]


def production_config_errors(state: Any, *, cors_origins: list[str]) -> list[str]:
    """检查生产模式必需的安全与运行配置，返回错误列表。"""
    errors: list[str] = []

    key_store = getattr(state, "key_store", None)
    if key_store is None or not getattr(key_store, "enabled", False):
        errors.append("API_KEY, API_KEYS or API_KEYS_FILE is required")
    else:
        health_fn = getattr(key_store, "health", None)
        if callable(health_fn):
            key_store_health = health_fn()
            if not bool(key_store_health.get("healthy", True)):
                if (
                    int(key_store_health.get("active", 1)) == 0
                    and int(key_store_health.get("expired", 0)) > 0
                ):
                    errors.append("API key store has no active (non-expired) keys")
                else:
                    errors.append("API key store is unhealthy")

    if getattr(state, "docs_enabled", False):
        errors.append("DOCS_ENABLED must be 0")

    audit = getattr(state, "audit", None)
    if audit is None:
        errors.append("AUDIT_LOG_PATH is required and must be writable")
    else:
        if getattr(audit, "path", None) is None or not getattr(audit, "enabled", False):
            errors.append("AUDIT_LOG_PATH is required and must be writable")
        if not getattr(audit, "fail_closed", False):
            errors.append("AUDIT_FAIL_CLOSED must be 1")
        if int(getattr(audit, "max_bytes", 0)) <= 0:
            errors.append("AUDIT_MAX_BYTES must be greater than 0")
        if int(getattr(audit, "min_free_bytes", 0)) <= 0:
            errors.append("AUDIT_MIN_FREE_BYTES must be greater than 0")
        if getattr(audit, "verify_on_start", True) is False:
            errors.append("AUDIT_VERIFY_ON_START must be 1")
        if not bool(getattr(audit, "fsync", True)):
            errors.append("AUDIT_FSYNC must be 1")
        if getattr(audit, "retention_error", None):
            errors.append(f"audit retention error: {audit.retention_error}")
        if getattr(audit, "last_error", None):
            errors.append(f"audit runtime error: {audit.last_error}")

    if "*" in cors_origins:
        errors.append("CORS_ALLOW_ORIGINS must not contain '*' in production")

    if int(getattr(state, "max_request_bytes", 0)) <= 0:
        errors.append("MAX_REQUEST_BYTES must be greater than 0")
    if int(getattr(state, "max_text_length", 0)) <= 0:
        errors.append("MAX_TEXT_LENGTH must be greater than 0")
    if int(getattr(state, "max_batch_size", 0)) <= 0:
        errors.append("MAX_BATCH_SIZE must be greater than 0")
    limiters = getattr(state, "limiters", None)
    if limiters is not None:
        if int(getattr(limiters, "default_limit", 0)) <= 0:
            errors.append("RATE_LIMIT_PER_MINUTE must be greater than 0")
        health_fn = getattr(limiters, "health", None)
        if callable(health_fn):
            limiter_health = health_fn()
            if not bool(limiter_health.get("healthy", True)):
                errors.append("rate limit store is unhealthy")

    return errors


async def _read_body(receive: Receive, limit: int) -> tuple[bytes, str]:
    """读取请求体；返回 (body, status)，status ∈ ok / too_large / disconnect。"""
    chunks: list[bytes] = []
    total = 0
    while True:
        message = await receive()
        if message["type"] == "http.disconnect":
            return b"", "disconnect"
        if message["type"] != "http.request":
            continue
        chunk = message.get("body", b"")
        total += len(chunk)
        if total > limit:
            return b"", "too_large"
        if chunk:
            chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks), "ok"


class RuntimeMiddleware:
    """统一处理请求 ID、请求体上限、安全头、访问日志与延迟指标。"""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        scope.setdefault("state", {})
        request_id = sanitize_request_id(_header_value(scope, b"x-request-id"))
        scope["state"]["request_id"] = request_id
        path = str(scope.get("path", ""))
        method = str(scope.get("method", "GET")).upper()
        is_check = path in _CHECK_PATHS
        started = time.perf_counter()
        metrics = _get_metrics(scope)

        if metrics is not None:
            metrics.begin_request(is_check=is_check)

        response_status = 500
        response_started = False
        metrics_finished = False

        async def send_wrapper(message: Message) -> None:
            nonlocal response_status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                response_status = int(message["status"])
                headers = list(message.get("headers", []))
                present = {key.lower() for key, _ in headers}
                if b"x-request-id" not in present:
                    headers.append((b"x-request-id", request_id.encode("latin-1")))
                for name, value in _SECURITY_HEADERS:
                    if name not in present:
                        headers.append((name, value))
                if (
                    b"cache-control" not in present
                    and (path.startswith("/api/") or path == "/metrics")
                ):
                    headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": headers}
            await send(message)

        async def finish(*, status_code: int | None = None) -> None:
            nonlocal metrics_finished, response_status
            if metrics_finished:
                return
            metrics_finished = True
            final_status = response_status if status_code is None else int(status_code)
            elapsed = time.perf_counter() - started
            if metrics is not None:
                metrics.end_request(elapsed, final_status)
            state = _get_app_state(scope)
            if getattr(state, "access_log_enabled", True):
                tenant, role = _extract_tenant(scope)
                access_logger.info(
                    json.dumps(
                        {
                            "ts": datetime.now(timezone.utc)
                            .isoformat(timespec="milliseconds")
                            .replace("+00:00", "Z"),
                            "event": "http_request",
                            "request_id": request_id,
                            "method": method,
                            "path": path,
                            "status": final_status,
                            "latency_ms": round(elapsed * 1000, 3),
                            "client_ip": _client_ip(scope),
                            "tenant": tenant,
                            "role": role,
                        },
                        ensure_ascii=True,
                        separators=(",", ":"),
                    )
                )

        async def send_json_response(status_code: int, code: int, msg: str) -> None:
            nonlocal response_status
            response_status = status_code
            payload = json.dumps(
                {"code": code, "msg": msg, "data": None},
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
            await send_wrapper(
                {
                    "type": "http.response.start",
                    "status": status_code,
                    "headers": _json_error_headers(len(payload)),
                }
            )
            await send_wrapper({"type": "http.response.body", "body": payload})

        state = _get_app_state(scope)
        configured_limit = getattr(state, "max_request_bytes", DEFAULT_MAX_REQUEST_BYTES)
        try:
            max_bytes = int(configured_limit)
        except (TypeError, ValueError):
            max_bytes = DEFAULT_MAX_REQUEST_BYTES
        if max_bytes <= 0:
            max_bytes = DEFAULT_MAX_REQUEST_BYTES

        replay_receive: Receive = receive
        if method in _BODY_METHODS:
            content_length = _header_value(scope, b"content-length")
            declared_too_large = False
            if content_length is not None:
                try:
                    declared_too_large = int(content_length.strip()) > max_bytes
                except ValueError:
                    declared_too_large = False
            if declared_too_large:
                await send_json_response(413, 1007, "request body too large")
                await finish(status_code=413)
                return
            body, body_status = await _read_body(receive, max_bytes)
            if body_status == "too_large":
                await send_json_response(413, 1007, "request body too large")
                await finish(status_code=413)
                return
            if body_status == "disconnect":
                await finish(status_code=499)
                return
            body_sent = False

            async def replay_receive() -> Message:
                nonlocal body_sent
                if not body_sent:
                    body_sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return {"type": "http.disconnect"}

        try:
            await self.app(scope, replay_receive, send_wrapper)
        except Exception:
            if not response_started:
                response_status = 500
            await finish(status_code=response_status)
            raise
        else:
            if not response_started:
                response_status = 500
            await finish(status_code=response_status)