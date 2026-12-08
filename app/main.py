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
from .engine import RISK_ORDER, ComplianceEngine, load_rules
from .ratelimit import SlidingWindowLimiter
from .schemas import BatchCheckRequest, CheckRequest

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

    if not text.strip():
        return error_response(1001, "text is empty")
    if len(text) > max_length:
        return error_response(1001, f"text exceeds {max_length} characters")

    return_suggestion = True if payload.options is None else payload.options.return_suggestion
    data = request.app.state.engine.check(text, return_suggestion=return_suggestion)
    return {"code": 0, "msg": "success", "data": data}


@app.post("/api/v1/ecommerce/compliance/check/batch")
async def check_batch(payload: BatchCheckRequest, request: Request) -> Any:
    texts = payload.texts
    max_length: int = request.app.state.max_text_length
    max_batch: int = request.app.state.max_batch_size

    if not texts:
        return error_response(1001, "texts is empty")
    if len(texts) > max_batch:
        return error_response(1001, f"texts exceeds {max_batch} items")
    for index, text in enumerate(texts):
        if not text.strip():
            return error_response(1001, f"texts[{index}] is empty")
        if len(text) > max_length:
            return error_response(1001, f"texts[{index}] exceeds {max_length} characters")

    return_suggestion = True if payload.options is None else payload.options.return_suggestion
    engine: ComplianceEngine = request.app.state.engine
    results = [
        {"index": index, **engine.check(text, return_suggestion=return_suggestion)}
        for index, text in enumerate(texts)
    ]

    risk_level = "none"
    for item in results:
        if RISK_ORDER[item["risk_level"]] > RISK_ORDER[risk_level]:
            risk_level = item["risk_level"]
    compliant_count = sum(1 for item in results if item["is_compliant"])

    return {
        "code": 0,
        "msg": "success",
        "data": {
            "total": len(results),
            "compliant_count": compliant_count,
            "non_compliant_count": len(results) - compliant_count,
            "risk_level": risk_level,
            "total_hits": sum(item["hit_count"] for item in results),
            "results": results,
        },
    }


@app.get("/api/v1/ecommerce/rules")
async def get_rules(request: Request) -> dict[str, Any]:
    ruleset = request.app.state.engine.ruleset
    return {
        "code": 0,
        "msg": "success",
        "data": {
            "rule_version": ruleset.version,
            "update_date": ruleset.update_date,
            "group_count": len(ruleset.groups),
            "keyword_count": ruleset.keyword_count,
            "groups": [
                {
                    "type": group.type,
                    "name": group.name,
                    "legal_basis": group.legal_basis,
                    "risk_level": group.risk_level,
                    "description": group.description,
                    "keyword_count": len(group.keywords),
                }
                for group in ruleset.groups
            ],
        },
    }
