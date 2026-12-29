"""MCP 工具层治理测试：可选鉴权、限流与审计。"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("mcp")

from app import mcp_server  # noqa: E402

CHECK_URL = "mcp:check"


class _FakeClient:
    def __init__(self, host: str) -> None:
        self.host = host


class _FakeRequest:
    def __init__(self, headers: dict[str, str] | None = None, host: str = "10.0.0.9") -> None:
        self.headers = headers or {}
        self.client = _FakeClient(host)


@pytest.fixture(autouse=True)
def _clean_mcp_env(monkeypatch: pytest.MonkeyPatch) -> Any:
    for name in (
        "API_KEY",
        "API_KEYS",
        "AUDIT_LOG_PATH",
        "AUDIT_FAIL_CLOSED",
        "AUDIT_SIGNING_PRIVATE_KEY_PATH",
        "AUDIT_SIGNING_PRIVATE_KEY",
        "AUDIT_SIGNING_KEY_ID",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS",
        "AUDIT_SIGNING_TRUSTED_PUBLIC_KEYS_PATH",
        "AUDIT_SIGNING_REVOKED_KEY_IDS",
        "AUDIT_SIGNING_REVOCATION_LIST_PATH",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY",
        "AUDIT_SIGNING_REVOCATION_PUBLIC_KEY_PATH",
        "MCP_AUTH_REQUIRED",
        "MCP_RATE_LIMIT_PER_MINUTE",
        "RATE_LIMIT_PER_MINUTE",
    ):
        monkeypatch.delenv(name, raising=False)
    mcp_server._reset_runtime_state()
    yield
    mcp_server._reset_runtime_state()


def _use_request(monkeypatch: pytest.MonkeyPatch, request: _FakeRequest) -> None:
    monkeypatch.setattr(mcp_server, "_current_http_request", lambda: request)


def _audit_lines(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def test_mcp_audit_check_batch_and_rules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    _use_request(
        monkeypatch,
        _FakeRequest({"X-Request-ID": "mcp-req-001", "X-API-Key": "not-configured"}),
    )

    single = mcp_server.check_compliance("这款面霜七天根治皱纹，全网最低价")
    assert single["risk_level"] == "high"
    batch = mcp_server.check_compliance_batch(["全网最低价", "正常描述"])
    assert batch["total"] == 2
    rules = mcp_server.list_compliance_rules()
    assert rules["rule_version"] == "v1.7"

    entries = _audit_lines(audit_path)
    assert [entry["endpoint"] for entry in entries] == ["mcp:check", "mcp:batch", "mcp:rules"]
    first = entries[0]
    assert first["tenant"] == "mcp-anonymous"
    assert first["role"] == "anonymous"
    assert first["transport"] == "http"
    assert first["client_ip"] == "10.0.0.9"
    assert first["request_id"] == "mcp-req-001"
    assert first["risk_level"] == "high"
    assert first["hit_count"] == 2
    assert first["rule_version"] == "v1.7"
    assert first["code"] == 0 and first["status"] == 200
    assert len(first["text_sha256"]) == 64
    assert first["key_id"] is None

    batch_entry = entries[1]
    assert batch_entry["risk_level"] == "high"
    assert batch_entry["hit_count"] == 1
    assert batch_entry["text_count"] == 2
    assert entries[2]["risk_level"] is None
    raw = audit_path.read_text(encoding="utf-8")
    assert "根治" not in raw
    assert "全网最低价" not in raw
    assert "not-configured" not in raw


def test_mcp_validation_error_is_audited(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    _use_request(monkeypatch, _FakeRequest())

    with pytest.raises(ValueError, match="text is empty"):
        mcp_server.check_compliance("   ")
    with pytest.raises(ValueError, match=r"texts\[1\] is empty"):
        mcp_server.check_compliance_batch(["正常文本", "  "])

    entries = _audit_lines(audit_path)
    assert [entry["endpoint"] for entry in entries] == ["mcp:check", "mcp:batch"]
    assert entries[0]["code"] == 1001 and entries[0]["status"] == 400
    assert entries[0]["risk_level"] is None
    assert entries[1]["code"] == 1001 and entries[1]["status"] == 400


def test_mcp_auth_required_and_tenant_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps(
            [
                {"key": "mcp-acme-secret", "tenant": "acme", "rate_limit": 1},
                {"key": "mcp-beta-secret", "tenant": "beta", "rate_limit": 2},
            ]
        ),
    )

    _use_request(monkeypatch, _FakeRequest())
    with pytest.raises(PermissionError, match="X-API-Key required"):
        mcp_server.check_compliance("测试")

    _use_request(monkeypatch, _FakeRequest({"X-API-Key": "wrong-key"}))
    with pytest.raises(PermissionError, match="invalid X-API-Key"):
        mcp_server.check_compliance("测试")

    acme_request = _FakeRequest({"X-API-Key": "mcp-acme-secret"})
    _use_request(monkeypatch, acme_request)
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"
    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        mcp_server.check_compliance("第二条")

    beta_request = _FakeRequest({"X-API-Key": "mcp-beta-secret"})
    _use_request(monkeypatch, beta_request)
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"

    entries = _audit_lines(audit_path)
    assert len(entries) == 5
    assert entries[0]["code"] == 1004 and entries[0]["status"] == 401
    assert entries[0]["tenant"] == "mcp-anonymous"
    assert entries[1]["code"] == 1004 and entries[1]["status"] == 401
    assert entries[2]["tenant"] == "acme" and entries[2]["role"] == "tenant"
    assert len(entries[2]["key_id"]) == 8
    assert entries[2]["code"] == 0 and entries[2]["status"] == 200
    assert entries[3]["tenant"] == "acme"
    assert entries[3]["code"] == 1003 and entries[3]["status"] == 429
    assert "rate limit exceeded" in entries[3]["error"]
    assert entries[4]["tenant"] == "beta"
    assert entries[4]["code"] == 0
    raw = audit_path.read_text(encoding="utf-8")
    assert "mcp-acme-secret" not in raw
    assert "mcp-beta-secret" not in raw


def test_mcp_auth_optional_rejects_invalid_presented_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "mcp-acme-secret", "tenant": "acme"}]),
    )

    _use_request(monkeypatch, _FakeRequest())
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"

    _use_request(monkeypatch, _FakeRequest({"X-API-Key": "bad"}))
    with pytest.raises(PermissionError, match="invalid X-API-Key"):
        mcp_server.check_compliance("测试")

    _use_request(monkeypatch, _FakeRequest({"X-API-Key": "mcp-acme-secret"}))
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"

    entries = _audit_lines(audit_path)
    assert [entry["tenant"] for entry in entries] == ["mcp-anonymous", "mcp-anonymous", "acme"]
    assert entries[1]["code"] == 1004
    assert entries[2]["role"] == "tenant"
    assert "mcp-acme-secret" not in audit_path.read_text(encoding="utf-8")


def test_mcp_anonymous_ip_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "1")

    _use_request(monkeypatch, _FakeRequest(host="10.1.1.1"))
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"
    with pytest.raises(RuntimeError, match="rate limit exceeded"):
        mcp_server.check_compliance("第二条")

    _use_request(monkeypatch, _FakeRequest(host="10.1.1.2"))
    assert mcp_server.check_compliance("测试")["risk_level"] == "none"

    entries = _audit_lines(audit_path)
    assert [entry["code"] for entry in entries] == [0, 1003, 0]
    assert entries[1]["status"] == 429
    assert entries[1]["client_ip"] == "10.1.1.1"
    assert entries[2]["client_ip"] == "10.1.1.2"


def test_mcp_tenant_zero_rate_limit_disables_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AUDIT_LOG_PATH", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MINUTE", "1")
    monkeypatch.setenv(
        "API_KEYS",
        json.dumps([{"key": "unlimited-secret", "tenant": "vip", "rate_limit": 0}]),
    )
    _use_request(monkeypatch, _FakeRequest({"X-API-Key": "unlimited-secret"}))

    for _ in range(3):
        assert mcp_server.check_compliance("测试")["risk_level"] == "none"


def test_mcp_auth_required_without_configured_keys_rejects(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    audit_path = tmp_path / "audit.jsonl"
    monkeypatch.setenv("AUDIT_LOG_PATH", str(audit_path))
    monkeypatch.setenv("MCP_AUTH_REQUIRED", "1")
    _use_request(monkeypatch, _FakeRequest({"X-API-Key": "anything"}))

    with pytest.raises(PermissionError, match="invalid X-API-Key"):
        mcp_server.check_compliance("测试")
    entries = _audit_lines(audit_path)
    assert entries[0]["code"] == 1004 and entries[0]["status"] == 401


def test_mcp_fail_closed_when_audit_write_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_path = tmp_path / "audit.jsonl"
    broken_path.mkdir()
    monkeypatch.setenv("AUDIT_LOG_PATH", str(broken_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    _use_request(monkeypatch, _FakeRequest())

    with pytest.raises(RuntimeError, match="audit unavailable"):
        mcp_server.check_compliance("正常描述")
    with pytest.raises(RuntimeError, match="audit unavailable"):
        mcp_server.check_compliance_batch(["正常描述"])
    with pytest.raises(RuntimeError, match="audit unavailable"):
        mcp_server.list_compliance_rules()

    status = mcp_server._get_audit().status()
    assert status["write_failures"] == 3
    assert status["records_written"] == 0
    assert status["healthy"] is False


def test_mcp_fail_closed_requires_audit_path(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "1")
    _use_request(monkeypatch, _FakeRequest())
    with pytest.raises(RuntimeError, match="audit unavailable"):
        mcp_server.check_compliance("正常描述")
    status = mcp_server._get_audit().status()
    assert status["configured"] is False
    assert status["write_failures"] == 1
    assert status["healthy"] is False


def test_mcp_audit_failure_observable_without_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken_path = tmp_path / "audit.jsonl"
    broken_path.mkdir()
    monkeypatch.setenv("AUDIT_LOG_PATH", str(broken_path))
    monkeypatch.setenv("AUDIT_FAIL_CLOSED", "0")
    _use_request(monkeypatch, _FakeRequest())

    result = mcp_server.check_compliance("正常描述")
    assert result["risk_level"] == "none"
    status = mcp_server._get_audit().status()
    assert status["write_failures"] == 1
    assert status["healthy"] is False