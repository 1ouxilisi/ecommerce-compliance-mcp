"""FastAPI 入口：单条检测、批量检测与规则查询。"""

from __future__ import annotations

import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from . import __version__
from .engine import ComplianceEngine, load_rules
from .ratelimit import SlidingWindowLimiter
from .schemas import BatchCheckRequest, CheckOptions, CheckRequest
from .service import CheckInputError, build_batch_result, rules_summary, validate_text

logger = logging.getLogger("ecommerce_compliance")

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "ecommerce_rules.json"


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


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
    rules_path = Path(os.getenv("RULES_PATH", str(DEFAULT_RULES_PATH)))
    ruleset = load_rules(rules_path)
    app.state.engine = ComplianceEngine(ruleset)
    app.state.max_text_length = _env_int("MAX_TEXT_LENGTH", 5000)
    app.state.max_batch_size = _env_int("MAX_BATCH_SIZE", 50)
    app.state.api_key = os.getenv("API_KEY", "").strip()
    app.state.limiter = SlidingWindowLimiter(_env_int("RATE_LIMIT_PER_MINUTE", 10))
    logger.info(
        "rules loaded: version=%s groups=%d keywords=%d",
        ruleset.version,
        len(ruleset.groups),
        ruleset.keyword_count,
    )
    yield


app = FastAPI(
    title="电商直播话术合规校验服务",
    description="面向智能体与自动化营销流程的营销话术前置风险预审接口。",
    version=__version__,
    lifespan=lifespan,
)


@app.middleware("http")
async def api_key_guard(request: Request, call_next):
    """设置 API_KEY 环境变量后，对 /api/* 启用 X-API-Key 校验。"""
    api_key = getattr(request.app.state, "api_key", "")
    if api_key and request.url.path.startswith("/api/"):
        if request.headers.get("x-api-key") != api_key:
            return error_response(1004, "unauthorized", status_code=401)
    return await call_next(request)


@app.middleware("http")
async def rate_limit_guard(request: Request, call_next):
    """单实例滑动窗口限流，默认 10 次/分钟/IP；RATE_LIMIT_PER_MINUTE=0 关闭。"""
    limiter: SlidingWindowLimiter | None = getattr(request.app.state, "limiter", None)
    if limiter is not None and request.url.path.startswith("/api/"):
        client_host = request.client.host if request.client else "unknown"
        allowed, retry_after = limiter.hit(client_host)
        if not allowed:
            return error_response(
                1003,
                "rate limit exceeded",
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )
    return await call_next(request)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["*"],
)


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
    return {"status": "ok", "service_version": __version__, **ruleset.metadata()}


@app.post("/api/v1/ecommerce/compliance/check")
async def check(payload: CheckRequest, request: Request) -> Any:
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
        return error_response(1001, str(exc))
    except ValueError as exc:
        return error_response(1002, str(exc))
    return {"code": 0, "msg": "success", "data": data}


@app.post("/api/v1/ecommerce/compliance/check/batch")
async def check_batch(payload: BatchCheckRequest, request: Request) -> Any:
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
        return error_response(1001, str(exc))
    except ValueError as exc:
        return error_response(1002, str(exc))
    return {"code": 0, "msg": "success", "data": data}


@app.get("/api/v1/ecommerce/rules")
async def get_rules(request: Request) -> dict[str, Any]:
    return {
        "code": 0,
        "msg": "success",
        "data": rules_summary(request.app.state.engine.ruleset),
    }
