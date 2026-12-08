"""MCP 工具层测试。"""

from __future__ import annotations

import pytest

pytest.importorskip("mcp")

from app import mcp_server  # noqa: E402


def test_check_compliance_tool() -> None:
    data = mcp_server.check_compliance("这款面霜七天根治皱纹")

    assert data["risk_level"] == "high"
    assert data["is_compliant"] is False
    assert data["hit_rules"][0]["keyword"] == "根治"
    assert data["suggestion"]


def test_check_compliance_rejects_empty() -> None:
    with pytest.raises(ValueError, match="text is empty"):
        mcp_server.check_compliance("   ")


def test_check_compliance_suggestion_disabled() -> None:
    data = mcp_server.check_compliance("全网最低价", return_suggestion=False)

    assert data["suggestion"] == ""


def test_batch_tool() -> None:
    data = mcp_server.check_compliance_batch(
        ["这款面霜七天根治皱纹", "这款杯子容量 500 毫升"]
    )

    assert data["total"] == 2
    assert data["compliant_count"] == 1
    assert data["risk_level"] == "high"
    assert [item["index"] for item in data["results"]] == [0, 1]


def test_batch_tool_rejects_empty_list() -> None:
    with pytest.raises(ValueError, match="texts is empty"):
        mcp_server.check_compliance_batch([])


def test_batch_tool_reports_bad_index() -> None:
    with pytest.raises(ValueError, match=r"texts\[1\] is empty"):
        mcp_server.check_compliance_batch(["正常文本", "  "])


def test_list_rules_tool() -> None:
    data = mcp_server.list_compliance_rules()

    assert data["rule_version"] == "v1.6"
    assert data["group_count"] == 24
    assert data["keyword_count"] == 371
    assert data["pattern_count"] == 34


def test_check_compliance_industry_scope() -> None:
    text = "天然翡翠A货吊坠，配鉴定证书，支持复检"

    general = mcp_server.check_compliance(text)
    jadeite = mcp_server.check_compliance(text, industry="jadeite")

    assert general["risk_level"] == "none"
    assert jadeite["risk_level"] == "low"


def test_http_env_override(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(mcp_server.mcp.settings, "host", "127.0.0.1")
    monkeypatch.setattr(mcp_server.mcp.settings, "port", 8000)
    monkeypatch.setenv("MCP_HOST", "0.0.0.0")
    monkeypatch.setenv("MCP_PORT", "18001")

    mcp_server._apply_http_env()

    assert mcp_server.mcp.settings.host == "0.0.0.0"
    assert mcp_server.mcp.settings.port == 18001


def test_http_env_rejects_bad_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("MCP_PORT", "not-a-port")

    with pytest.raises(ValueError, match="MCP_PORT must be an integer"):
        mcp_server._apply_http_env()
