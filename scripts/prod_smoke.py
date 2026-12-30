#!/usr/bin/env python3
"""生产栈冒烟验收：TLS 入口、就绪探针、鉴权、检测接口、审计校验与 MCP 入口。"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import socket
import ssl
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

try:
    from app import __version__ as DEFAULT_VERSION
except Exception:  # pragma: no cover - 允许脱离仓库目录运行
    DEFAULT_VERSION = "unknown"


class _ResolveHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, port: int, *, connect_ip: str | None = None, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        self.sock = socket.create_connection(
            (self._connect_ip or self.host, self.port), self.timeout
        )


class _ResolveHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, port: int, *, connect_ip: str | None = None, **kwargs: Any) -> None:
        super().__init__(host, port, **kwargs)
        self._connect_ip = connect_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._connect_ip or self.host, self.port), self.timeout
        )
        if self._tunnel_host:
            self.sock = raw_socket
            self._tunnel()
        self.sock = self._context.wrap_socket(raw_socket, server_hostname=self.host)


def _request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
    connect_ip: str | None = None,
    context: ssl.SSLContext | None = None,
) -> tuple[int, dict[str, str], bytes]:
    parts = urlsplit(url)
    host = parts.hostname or "127.0.0.1"
    port = parts.port or (443 if parts.scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    request_headers = {"Connection": "close"}
    if headers:
        request_headers.update(headers)
    if parts.scheme == "https":
        conn: http.client.HTTPConnection = _ResolveHTTPSConnection(
            host,
            port,
            connect_ip=connect_ip,
            timeout=timeout,
            context=context or ssl.create_default_context(),
        )
    else:
        conn = _ResolveHTTPConnection(host, port, connect_ip=connect_ip, timeout=timeout)
    try:
        conn.request(method, path, body=body, headers=request_headers)
        response = conn.getresponse()
        payload = response.read()
        response_headers = {key.lower(): value for key, value in response.getheaders()}
        return response.status, response_headers, payload
    finally:
        conn.close()


def _json_body(payload: bytes) -> Any:
    try:
        return json.loads(payload.decode("utf-8"))
    except Exception:
        return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="电商合规服务生产栈冒烟验收")
    parser.add_argument("--api-base", default="https://api.localhost")
    parser.add_argument("--mcp-base", default="https://mcp.localhost")
    parser.add_argument("--connect-ip", default="127.0.0.1")
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--api-key-env", default="API_KEY")
    parser.add_argument("--mcp-token", default=None)
    parser.add_argument("--mcp-token-env", default="MCP_TOKEN")
    parser.add_argument("--ca-cert", default=None)
    parser.add_argument("--insecure", action="store_true")
    parser.add_argument("--expect-version", default=DEFAULT_VERSION)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--skip-mcp", action="store_true")
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    api_key = args.api_key or os.getenv(args.api_key_env, "") or ""
    mcp_token = args.mcp_token or os.getenv(args.mcp_token_env, "") or ""
    if not api_key:
        parser.error("API key is required via --api-key or API_KEY env")
    if not args.skip_mcp and not mcp_token:
        parser.error("MCP token is required via --mcp-token or MCP_TOKEN env")

    context: ssl.SSLContext | None = None
    if args.api_base.startswith("https://") or args.mcp_base.startswith("https://"):
        context = ssl.create_default_context(cafile=args.ca_cert) if args.ca_cert else ssl.create_default_context()
        if args.insecure:
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

    checks: list[dict[str, Any]] = []

    def add(name: str, passed: bool, status: int | None = None, detail: str = "") -> None:
        checks.append(
            {"name": name, "passed": bool(passed), "http_status": status, "detail": detail[:240]}
        )

    def call(
        base: str,
        path: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, str], bytes]:
        body = None
        request_headers = dict(headers or {})
        if payload is not None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            request_headers.setdefault("Content-Type", "application/json")
        return _request(
            base.rstrip("/") + path,
            method=method,
            headers=request_headers,
            body=body,
            timeout=args.timeout,
            connect_ip=args.connect_ip or None,
            context=context,
        )

    status, _, raw = call(args.api_base, "/healthz")
    health = _json_body(raw) or {}
    audit = health.get("audit") if isinstance(health, dict) else None
    rate_limit = health.get("rate_limit") if isinstance(health, dict) else None
    auth = health.get("auth") if isinstance(health, dict) else None
    add(
        "healthz",
        status == 200
        and health.get("status") == "ok"
        and health.get("service_version") == args.expect_version
        and isinstance(audit, dict)
        and audit.get("healthy") is True
        and audit.get("fail_closed") is True
        and isinstance(rate_limit, dict)
        and rate_limit.get("healthy") is True
        and rate_limit.get("backend") == "sqlite"
        and isinstance(auth, dict)
        and auth.get("healthy") is True
        and auth.get("source") in ("env", "file")
        and int(auth.get("keys", 0)) >= 1
        and int(auth.get("active", 0)) >= 1
        and int(auth.get("active", 0)) + int(auth.get("expired", 0))
        == int(auth.get("keys", 0)),
        status,
        f"version={health.get('service_version')} audit_healthy={(audit or {}).get('healthy')} "
        f"rate_limit_backend={(rate_limit or {}).get('backend')} rate_limit_healthy={(rate_limit or {}).get('healthy')} "
        f"auth_source={(auth or {}).get('source')} auth_healthy={(auth or {}).get('healthy')} "
        f"auth_keys={(auth or {}).get('keys')} auth_active={(auth or {}).get('active')} "
        f"auth_expired={(auth or {}).get('expired')}",
    )

    status, _, raw = call(args.api_base, "/readyz")
    ready = _json_body(raw) or {}
    add(
        "readyz",
        status == 200
        and ready.get("status") == "ready"
        and ready.get("checks") == {
            "rules": "ok",
            "audit": "ok",
            "rate_limit": "ok",
            "auth": "ok",
        },
        status,
        json.dumps(ready.get("checks") if isinstance(ready, dict) else None, ensure_ascii=False),
    )

    status, _, _ = call(args.api_base, "/docs")
    add("docs_disabled", status == 404, status, "DOCS_ENABLED=0")

    check_payload = {"text": "这款面霜七天根治皱纹，全网最低价，央视推荐"}
    status, _, raw = call(
        args.api_base, "/api/v1/ecommerce/compliance/check", method="POST", payload=check_payload
    )
    body = _json_body(raw) or {}
    add("check_requires_api_key", status == 401 and body.get("code") == 1004, status, f"code={body.get('code')}")

    auth_headers = {"X-API-Key": api_key}
    status, response_headers, raw = call(
        args.api_base,
        "/api/v1/ecommerce/compliance/check",
        method="POST",
        headers=auth_headers,
        payload=check_payload,
    )
    body = _json_body(raw) or {}
    data = body.get("data") if isinstance(body, dict) else None
    add(
        "check_authenticated",
        status == 200
        and body.get("code") == 0
        and isinstance(data, dict)
        and data.get("risk_level") == "high"
        and bool(response_headers.get("x-request-id")),
        status,
        f"risk={((data or {}).get('risk_level'))} request_id_header={bool(response_headers.get('x-request-id'))}",
    )

    status, _, raw = call(args.api_base, "/metrics")
    add("metrics_requires_api_key", status == 401, status, "")
    status, _, raw = call(args.api_base, "/metrics", headers=auth_headers)
    add(
        "metrics_authenticated",
        status == 200 and b"ecommerce_compliance_request_duration_seconds" in raw,
        status,
        "",
    )
    add(
        "metrics_rate_limit",
        status == 200
        and b'ecommerce_compliance_rate_limit_backend_info{backend="sqlite"} 1' in raw
        and b"ecommerce_compliance_rate_limit_healthy 1" in raw
        and b"ecommerce_compliance_rate_limit_rejections_total" in raw
        and b"ecommerce_compliance_rate_limit_store_errors_total 0" in raw,
        status,
        "backend=sqlite healthy=1 store_errors=0",
    )
    add(
        "metrics_auth",
        status == 200
        and b"ecommerce_compliance_auth_healthy 1" in raw
        and b"ecommerce_compliance_auth_file_configured" in raw
        and b"ecommerce_compliance_auth_active_keys" in raw
        and b"ecommerce_compliance_auth_expired_keys" in raw
        and b"ecommerce_compliance_auth_reloads_total" in raw
        and b"ecommerce_compliance_auth_reload_errors_total" in raw
        and b"ecommerce_compliance_auth_store_errors_total 0" in raw
        and b"ecommerce_compliance_audit_startup_verify_enabled 1" in raw
        and b"ecommerce_compliance_audit_startup_verify_valid 1" in raw,
        status,
        "auth_healthy=1 store_errors=0 audit_startup_verify=1/1",
    )
    add(
        "metrics_audit_disk_guard",
        status == 200
        and b"ecommerce_compliance_audit_disk_free_bytes " in raw
        and b"ecommerce_compliance_audit_disk_min_free_bytes " in raw
        and b"ecommerce_compliance_audit_disk_low 0" in raw,
        status,
        "disk_free_bytes/metrics present disk_low=0",
    )
    add(
        "metrics_audit_fsync",
        status == 200 and b"ecommerce_compliance_audit_fsync_enabled 1" in raw,
        status,
        f"audit_fsync_enabled={'1' if b'ecommerce_compliance_audit_fsync_enabled 1' in raw else 'missing'}",
    )

    add(
        "metrics_audit_dir_fsync",
        status == 200 and b"ecommerce_compliance_audit_dir_fsync_enabled 1" in raw,
        status,
        f"audit_dir_fsync_enabled={'1' if b'ecommerce_compliance_audit_dir_fsync_enabled 1' in raw else 'missing'}",
    )
    add(
        "metrics_audit_retention",
        status == 200
        and b"ecommerce_compliance_audit_retention_segments 0" in raw
        and b"ecommerce_compliance_audit_retention_max_bytes 0" in raw
        and b"ecommerce_compliance_audit_retention_max_age_seconds 0" in raw
        and b"ecommerce_compliance_audit_retention_retained_bytes " in raw
        and b"ecommerce_compliance_audit_retention_over_budget 0" in raw
        and b"ecommerce_compliance_audit_retention_over_age 0" in raw
        and b"ecommerce_compliance_audit_retention_pruned_segments_total 0" in raw
        and b"ecommerce_compliance_audit_retention_pruned_bytes_total 0" in raw
        and b"ecommerce_compliance_audit_startup_retention_checked 1" in raw
        and b"ecommerce_compliance_audit_startup_retention_pruned_segments 0" in raw
        and b"ecommerce_compliance_audit_startup_retention_pruned_bytes 0" in raw
        and b"ecommerce_compliance_audit_startup_retention_manifest_updated 0" in raw,
        status,
        "audit_retention_segments=0 max_bytes=0 max_age=0 over_budget=0 over_age=0 startup_checked=1 pruned_total=0",
    )

    status, _, raw = call(args.api_base, "/api/v1/audit/verify", headers=auth_headers)
    body = _json_body(raw) or {}
    verify_data = body.get("data") if isinstance(body, dict) else None
    add(
        "audit_chain_verify",
        status == 200 and body.get("code") == 0 and isinstance(verify_data, dict) and verify_data.get("valid") is True,
        status,
        f"valid={(verify_data or {}).get('valid')}",
    )

    status, _, raw = call(args.api_base, "/api/v1/audit/status", headers=auth_headers)
    body = _json_body(raw) or {}
    audit_status = body.get("data") if isinstance(body, dict) else None
    add(
        "audit_startup_verify",
        status == 200
        and body.get("code") == 0
        and isinstance(audit_status, dict)
        and audit_status.get("startup_verify_enabled") is True
        and audit_status.get("startup_verify_performed") is True
        and audit_status.get("startup_verify_valid") is True
        and audit_status.get("startup_verify_error") is None
        and int(audit_status.get("startup_verify_checked_lines", 0)) >= 1
        and audit_status.get("startup_verify_last_seq") is not None,
        status,
        f"enabled={(audit_status or {}).get('startup_verify_enabled')} "
        f"performed={(audit_status or {}).get('startup_verify_performed')} "
        f"valid={(audit_status or {}).get('startup_verify_valid')} "
        f"checked_lines={(audit_status or {}).get('startup_verify_checked_lines')} "
        f"segments={(audit_status or {}).get('startup_verify_segments')}",
    )
    add(
        "audit_disk_guard",
        status == 200
        and body.get("code") == 0
        and isinstance(audit_status, dict)
        and int(audit_status.get("min_free_bytes", 0)) > 0
        and isinstance(audit_status.get("disk_free_bytes"), int)
        and int(audit_status["disk_free_bytes"]) >= int(audit_status["min_free_bytes"])
        and audit_status.get("disk_low") is False
        and audit_status.get("startup_disk_checked") is True
        and isinstance(audit_status.get("startup_disk_free_bytes"), int)
        and audit_status.get("startup_disk_low") is False,
        status,
        f"min_free_bytes={(audit_status or {}).get('min_free_bytes')} "
        f"disk_free_bytes={(audit_status or {}).get('disk_free_bytes')} "
        f"disk_low={(audit_status or {}).get('disk_low')} "
        f"startup_disk_checked={(audit_status or {}).get('startup_disk_checked')} "
        f"startup_disk_low={(audit_status or {}).get('startup_disk_low')}",
    )
    add(
        "audit_fsync_guard",
        status == 200
        and body.get("code") == 0
        and isinstance(audit_status, dict)
        and audit_status.get("fsync_enabled") is True,
        status,
        f"fsync_enabled={(audit_status or {}).get('fsync_enabled')}",
    )
    add(
        "audit_dir_fsync_guard",
        status == 200
        and body.get("code") == 0
        and isinstance(audit_status, dict)
        and audit_status.get("dir_fsync_enabled") is True,
        status,
        f"dir_fsync_enabled={(audit_status or {}).get('dir_fsync_enabled')}",
    )
    add(
        "audit_retention_guard",
        status == 200
        and body.get("code") == 0
        and isinstance(audit_status, dict)
        and audit_status.get("retention_segments") == 0
        and audit_status.get("retention_max_bytes") == 0
        and audit_status.get("retention_max_age_seconds") == 0
        and audit_status.get("retention_enabled") is False
        and audit_status.get("retention_manifest_configured") is True
        and audit_status.get("retention_manifest_exists") is False
        and isinstance(audit_status.get("retention_retained_bytes"), int)
        and audit_status.get("retention_retained_bytes") >= 0
        and audit_status.get("retention_over_budget") is False
        and audit_status.get("retention_over_age") is False
        and audit_status.get("retention_pruned_segments") == 0
        and audit_status.get("retention_pruned_bytes") == 0
        and audit_status.get("retention_error") is None
        and audit_status.get("startup_retention_checked") is True
        and audit_status.get("startup_retention_pruned_segments") == 0
        and audit_status.get("startup_retention_pruned_bytes") == 0
        and audit_status.get("startup_retention_manifest_updated") is False
        and audit_status.get("startup_retention_error") is None,
        status,
        f"retention_segments={(audit_status or {}).get('retention_segments')} "
        f"retention_max_bytes={(audit_status or {}).get('retention_max_bytes')} "
        f"retention_max_age_seconds={(audit_status or {}).get('retention_max_age_seconds')} "
        f"retention_over_age={(audit_status or {}).get('retention_over_age')} "
        f"startup_retention_checked={(audit_status or {}).get('startup_retention_checked')} "
        f"retention_retained_bytes={(audit_status or {}).get('retention_retained_bytes')} "
        f"retention_over_budget={(audit_status or {}).get('retention_over_budget')} "
        f"retention_manifest_exists={(audit_status or {}).get('retention_manifest_exists')} "
        f"retention_pruned_segments={(audit_status or {}).get('retention_pruned_segments')}",
    )

    status, _, raw = call(
        args.api_base, "/api/v1/audit/retention/plan?segments=1", headers=auth_headers
    )
    body = _json_body(raw) or {}
    plan_data = body.get("data") if isinstance(body, dict) else None
    add(
        "audit_retention_plan",
        status == 200
        and body.get("code") == 0
        and isinstance(plan_data, dict)
        and plan_data.get("available") is True
        and isinstance(plan_data.get("current_policy"), dict)
        and (plan_data.get("current_policy") or {}).get("segments") == 0
        and isinstance(plan_data.get("policy"), dict)
        and (plan_data.get("policy") or {}).get("segments") == 1
        and plan_data.get("overrides") == {"segments": 1}
        and plan_data.get("keep_segments") == []
        and plan_data.get("prune_segments") == []
        and plan_data.get("manifest_update_required") is False,
        status,
        f"available={(plan_data or {}).get('available')} "
        f"policy_segments={((plan_data or {}).get('policy') or {}).get('segments')} "
        f"keep={(plan_data or {}).get('keep_segments')} "
        f"prune={(plan_data or {}).get('prune_segments')}",
    )

    status, _, raw = call(
        args.api_base,
        "/api/v1/audit/retention/reconcile",
        method="POST",
        headers=auth_headers,
    )
    body = _json_body(raw) or {}
    reconcile_data = body.get("data") if isinstance(body, dict) else None
    add(
        "audit_retention_reconcile",
        status == 200
        and body.get("code") == 0
        and isinstance(reconcile_data, dict)
        and reconcile_data.get("available") is True
        and reconcile_data.get("reason") == "ok"
        and reconcile_data.get("changed") is False
        and reconcile_data.get("manifest_updated") is False
        and reconcile_data.get("pruned_segments") == 0
        and reconcile_data.get("pruned_bytes") == 0
        and isinstance(reconcile_data.get("before_plan"), dict)
        and isinstance(reconcile_data.get("after_plan"), dict),
        status,
        f"available={(reconcile_data or {}).get('available')} "
        f"changed={(reconcile_data or {}).get('changed')} "
        f"pruned={(reconcile_data or {}).get('pruned_segments')} "
        f"reason={(reconcile_data or {}).get('reason')}",
    )

    status, _, raw = call(args.api_base, "/api/v1/audit/status", headers=auth_headers)
    body = _json_body(raw) or {}
    manual_status = body.get("data") if isinstance(body, dict) else None
    add(
        "audit_manual_retention_status",
        status == 200
        and body.get("code") == 0
        and isinstance(manual_status, dict)
        and manual_status.get("manual_retention_checked") is True
        and manual_status.get("manual_retention_checked_at") is not None
        and manual_status.get("manual_retention_pruned_segments") == 0
        and manual_status.get("manual_retention_pruned_bytes") == 0
        and manual_status.get("manual_retention_manifest_updated") is False
        and manual_status.get("manual_retention_error") is None
        and manual_status.get("healthy") is True,
        status,
        f"checked={(manual_status or {}).get('manual_retention_checked')} "
        f"pruned={(manual_status or {}).get('manual_retention_pruned_segments')} "
        f"manifest_updated={(manual_status or {}).get('manual_retention_manifest_updated')} "
        f"error={(manual_status or {}).get('manual_retention_error')}",
    )

    add(
        "audit_auto_retention_status",
        status == 200
        and body.get("code") == 0
        and isinstance(manual_status, dict)
        and manual_status.get("auto_retention_enabled") is False
        and manual_status.get("auto_retention_interval_seconds") == 0
        and manual_status.get("auto_retention_scheduler_expected") is False
        and manual_status.get("auto_retention_scheduler_running") is False
        and manual_status.get("auto_retention_scheduler_degraded") is False
        and manual_status.get("auto_retention_scheduler_started_at") is None
        and manual_status.get("auto_retention_overdue") is False
        and manual_status.get("auto_retention_overdue_grace_seconds") == 300
        and manual_status.get("auto_retention_lock_timeout_seconds") == 30
        and manual_status.get("auto_retention_jitter_seconds") == 0
        and manual_status.get("auto_retention_backoff_max_seconds") == 0
        and manual_status.get("auto_retention_next_delay_seconds") is None
        and manual_status.get("auto_retention_last_jitter_seconds") is None
        and manual_status.get("auto_retention_backoff_active") is False
        and manual_status.get("auto_retention_history_size") == 20
        and manual_status.get("auto_retention_recent_runs") == []
        and manual_status.get("auto_retention_recoveries") == 0
        and manual_status.get("auto_retention_last_failure_at") is None
        and manual_status.get("auto_retention_last_failure_error") is None
        and manual_status.get("auto_retention_paused") is False
        and manual_status.get("auto_retention_paused_at") is None
        and manual_status.get("auto_retention_last_resumed_at") is None
        and manual_status.get("auto_retention_pauses") == 0
        and manual_status.get("auto_retention_resumes") == 0
        and manual_status.get("auto_retention_control_shared") is True
        and manual_status.get("auto_retention_control_sequence") == 0
        and manual_status.get("auto_retention_control_sync_errors") == 0
        and manual_status.get("auto_retention_control_last_sync_error") is None
        and manual_status.get("auto_retention_control_signature_required") is False
        and manual_status.get("auto_retention_control_signed") is False
        and manual_status.get("auto_retention_control_signature_key_id") is None
        and manual_status.get("auto_retention_control_anchor_configured") is True
        and manual_status.get("auto_retention_control_anchor_sequence") == 0
        and manual_status.get("auto_retention_control_anchor_hash") is None
        and manual_status.get("auto_retention_control_anchor_entries") == 0
        and manual_status.get("auto_retention_control_witness_configured") is True
        and manual_status.get("auto_retention_control_witness_sequence") == 0
        and manual_status.get("auto_retention_control_witness_hash") is None
        and manual_status.get("auto_retention_control_witness_entries") == 0
        and manual_status.get("auto_retention_control_witness_pin_configured") is False
        and manual_status.get("auto_retention_control_witness_pin_sequence") == 0
        and manual_status.get("auto_retention_control_witness_pin_hash") is None
        and manual_status.get("auto_retention_control_witness_pin_entries") == 0
        and manual_status.get("auto_retention_control_witness_pin_lag_entries") == 0
        and manual_status.get("auto_retention_lock_timeouts") == 0
        and manual_status.get("auto_retention_last_lock_wait_seconds") is None
        and manual_status.get("auto_retention_last_crypto_lock_wait_seconds") is None
        and manual_status.get("auto_retention_last_instance_lock_wait_seconds") is None
        and manual_status.get("auto_retention_last_file_lock_wait_seconds") is None
        and manual_status.get("auto_retention_last_started_at") is None
        and manual_status.get("auto_retention_last_duration_seconds") is None
        and manual_status.get("auto_retention_next_run_at") is None
        and manual_status.get("auto_retention_runs") == 0
        and manual_status.get("auto_retention_failures") == 0
        and manual_status.get("auto_retention_consecutive_failures") == 0
        and manual_status.get("auto_retention_checked") is False
        and manual_status.get("auto_retention_pruned_segments") == 0
        and manual_status.get("auto_retention_pruned_bytes") == 0
        and manual_status.get("auto_retention_manifest_updates") == 0
        and manual_status.get("auto_retention_error") is None,
        status,
        f"enabled={(manual_status or {}).get('auto_retention_enabled')} "
        f"interval={(manual_status or {}).get('auto_retention_interval_seconds')} "
        f"running={(manual_status or {}).get('auto_retention_scheduler_running')} "
        f"paused={(manual_status or {}).get('auto_retention_paused')} "
        f"runs={(manual_status or {}).get('auto_retention_runs')}",
    )

    pause_status, _, pause_raw = call(
        args.api_base,
        "/api/v1/audit/retention/auto/pause",
        method="POST",
        headers=auth_headers,
    )
    pause_body = _json_body(pause_raw) or {}
    resume_status, _, resume_raw = call(
        args.api_base,
        "/api/v1/audit/retention/auto/resume",
        method="POST",
        headers=auth_headers,
    )
    resume_body = _json_body(resume_raw) or {}
    add(
        "audit_auto_retention_control_conflict",
        pause_status == 409
        and pause_body.get("code") == 1011
        and "not enabled" in str(pause_body.get("msg"))
        and resume_status == 409
        and resume_body.get("code") == 1011
        and "not enabled" in str(resume_body.get("msg")),
        pause_status,
        f"pause_code={pause_body.get('code')} resume_code={resume_body.get('code')} "
        f"msg={pause_body.get('msg')}",
    )

    status, _, raw = call(args.api_base, "/metrics", headers=auth_headers)
    metrics_text = raw.decode("utf-8", errors="replace") if status == 200 else ""
    add(
        "metrics_audit_manual_retention",
        status == 200
        and "ecommerce_compliance_audit_manual_retention_checked 1" in metrics_text
        and "ecommerce_compliance_audit_manual_retention_pruned_segments 0" in metrics_text
        and "ecommerce_compliance_audit_manual_retention_pruned_bytes 0" in metrics_text
        and "ecommerce_compliance_audit_manual_retention_manifest_updated 0" in metrics_text,
        status,
        "checked=1 pruned_segments=0 pruned_bytes=0 manifest_updated=0",
    )

    add(
        "metrics_audit_auto_retention",
        status == 200
        and "ecommerce_compliance_audit_auto_retention_enabled 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_interval_seconds 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_scheduler_running 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_scheduler_degraded 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_overdue 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_overdue_grace_seconds 300" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_lock_timeout_seconds 30" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_jitter_seconds 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_backoff_max_seconds 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_next_delay_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_jitter_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_backoff_active 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_history_size 20" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_history_entries 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_recoveries_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_paused 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_pauses_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_resumes_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_shared 1" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_sequence 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_sync_errors_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_signature_required 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_signed 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_anchor_configured 1" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_anchor_sequence 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_anchor_entries 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_configured 1" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_sequence 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_entries 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_pin_configured 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_pin_sequence 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_pin_entries 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_control_witness_pin_lag_entries 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_lock_timeouts_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_lock_wait_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_crypto_lock_wait_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_instance_lock_wait_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_file_lock_wait_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_duration_seconds 0.000000" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_runs_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_failures_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_pruned_segments 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_pruned_bytes 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_manifest_updates_total 0" in metrics_text
        and "ecommerce_compliance_audit_auto_retention_last_manifest_updated 0" in metrics_text,
        status,
        "enabled=0 interval=0 running=0 runs=0 failures=0",
    )

    if not args.skip_mcp:
        mcp_gateway_headers = {"Authorization": f"Bearer {mcp_token}"}
        status, _, raw = call(args.mcp_base, "/healthz", headers=mcp_gateway_headers)
        mcp_health = _json_body(raw) or {}
        mcp_checks = mcp_health.get("checks") if isinstance(mcp_health, dict) else None
        mcp_rate_limit = mcp_health.get("rate_limit") if isinstance(mcp_health, dict) else None
        mcp_auth = mcp_health.get("auth") if isinstance(mcp_health, dict) else None
        add(
            "mcp_healthz",
            status == 200
            and mcp_health.get("status") == "ok"
            and mcp_health.get("service_version") == args.expect_version
            and mcp_checks == {
                "rules": "ok",
                "audit": "ok",
                "rate_limit": "ok",
                "auth": "ok",
            }
            and isinstance(mcp_rate_limit, dict)
            and mcp_rate_limit.get("healthy") is True
            and mcp_rate_limit.get("backend") == "sqlite"
            and isinstance(mcp_auth, dict)
            and mcp_auth.get("healthy") is True
            and mcp_auth.get("source") in ("env", "file"),
            status,
            f"version={mcp_health.get('service_version')} checks={json.dumps(mcp_checks, ensure_ascii=False)} "
            f"rate_limit_backend={(mcp_rate_limit or {}).get('backend')} "
            f"auth_source={(mcp_auth or {}).get('source')}",
        )
        status, _, raw = call(args.mcp_base, "/readyz", headers=mcp_gateway_headers)
        mcp_ready = _json_body(raw) or {}
        mcp_ready_checks = mcp_ready.get("checks") if isinstance(mcp_ready, dict) else None
        add(
            "mcp_readyz",
            status == 200
            and mcp_ready.get("status") == "ready"
            and mcp_ready_checks == {
                "rules": "ok",
                "audit": "ok",
                "rate_limit": "ok",
                "auth": "ok",
            },
            status,
            json.dumps(mcp_ready_checks, ensure_ascii=False),
        )

        mcp_payload = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "prod-smoke", "version": "1.0"},
            },
        }
        mcp_headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        status, _, raw = call(
            args.mcp_base, "/mcp", method="POST", headers=mcp_headers, payload=mcp_payload
        )
        add("mcp_requires_bearer", status == 401, status, "")

        status, _, raw = call(
            args.mcp_base,
            "/mcp",
            method="POST",
            headers={**mcp_headers, "Authorization": f"Bearer {mcp_token}"},
            payload=mcp_payload,
        )
        body = _json_body(raw) or {}
        error = body.get("error") if isinstance(body, dict) else None
        add(
            "mcp_requires_api_key",
            status == 401 and isinstance(error, dict) and error.get("code") == -32001,
            status,
            f"code={error.get('code') if isinstance(error, dict) else None}",
        )

        status, _, raw = call(
            args.mcp_base,
            "/mcp",
            method="POST",
            headers={**mcp_headers, "Authorization": f"Bearer {mcp_token}", "X-API-Key": api_key},
            payload=mcp_payload,
        )
        text = raw.decode("utf-8", "replace")
        add(
            "mcp_initialize",
            status == 200 and ("serverInfo" in text or "protocolVersion" in text),
            status,
            f"bytes={len(raw)}",
        )

    summary = {
        "api_base": args.api_base,
        "mcp_base": args.mcp_base,
        "expect_version": args.expect_version,
        "passed": all(item["passed"] for item in checks),
        "checks": checks,
    }
    output = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())