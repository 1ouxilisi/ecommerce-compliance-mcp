"""MCP 服务：把合规检测能力暴露为 MCP 工具（默认 stdio）。"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP

from .engine import ComplianceEngine, load_rules
from .service import build_batch_result, rules_summary, validate_text

DEFAULT_RULES_PATH = Path(__file__).resolve().parent.parent / "rules" / "ecommerce_rules.json"

_engine: ComplianceEngine | None = None


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def get_engine() -> ComplianceEngine:
    """进程内复用同一份规则，避免每次调用都读盘。"""
    global _engine
    if _engine is None:
        rules_path = Path(os.getenv("RULES_PATH", str(DEFAULT_RULES_PATH)))
        _engine = ComplianceEngine(load_rules(rules_path))
    return _engine


def _max_text_length() -> int:
    return _env_int("MAX_TEXT_LENGTH", 5000)


def _max_batch_size() -> int:
    return _env_int("MAX_BATCH_SIZE", 50)


mcp = FastMCP(
    "ecommerce-compliance",
    instructions=(
        "电商直播话术合规校验。用于直播脚本、商品文案、短视频口播稿发布前的风险预审，"
        "规则库 v1.6 覆盖绝对化用语、虚假宣传、医疗功效、迷信功效、站外导流、诱导互动、"
        "价格与资质举证、翡翠/化妆品/食品行业专项等 24 类违规。"
        "检测为确定性关键词与正则匹配，不调用大模型；命中结果包含原文位置与改写建议。"
    ),
    host=os.getenv("MCP_HOST", "127.0.0.1"),
    port=_env_int("MCP_PORT", 8001),
)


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
    validate_text(text, _max_text_length())
    return get_engine().check(
        text,
        return_suggestion=return_suggestion,
        industry=industry,
        platform=platform,
    )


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
    return build_batch_result(
        get_engine(),
        texts,
        max_length=_max_text_length(),
        max_batch=_max_batch_size(),
        return_suggestion=return_suggestion,
        industry=industry,
        platform=platform,
    )


@mcp.tool()
def list_compliance_rules() -> dict[str, Any]:
    """查询当前规则库版本、类目、法规依据与词条数量。"""
    return rules_summary(get_engine().ruleset)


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


def main() -> None:
    transport = os.getenv("MCP_TRANSPORT", "stdio").strip() or "stdio"
    if transport != "stdio":
        _apply_http_env()
    mcp.run(transport=transport)  # type: ignore[arg-type]


if __name__ == "__main__":
    main()
