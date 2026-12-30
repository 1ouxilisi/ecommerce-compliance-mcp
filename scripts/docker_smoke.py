#!/usr/bin/env python3
"""Docker 冒烟测试：构建 api/mcp 两个 target，起容器并验证关键接口。

用法（仓库根目录，需要 Docker daemon 已启动）：
    python scripts/docker_smoke.py
    python scripts/docker_smoke.py --skip-mcp
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parent.parent
API_IMAGE = "ecommerce-compliance-mcp:smoke"
MCP_IMAGE = "ecommerce-compliance-mcp:smoke-mcp"
API_KEY = "smoke-key"
API_CONTAINER = "ecommerce-compliance-smoke-api"
MCP_CONTAINER = "ecommerce-compliance-smoke-mcp"


def find_docker() -> str:
    found = shutil.which("docker")
    if found:
        return found
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files"))
        / "Docker"
        / "Docker"
        / "resources"
        / "bin"
        / "docker.exe"
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    raise SystemExit("找不到 docker 命令；请先安装并启动 Docker Desktop 或 Docker Engine")


def run(cmd: list[str], *, capture: bool = False) -> subprocess.CompletedProcess[str]:
    print("$ " + " ".join(cmd), flush=True)
    return subprocess.run(
        cmd,
        cwd=ROOT,
        check=True,
        text=True,
        capture_output=capture,
    )


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def wait_http(url: str, timeout: float = 90.0) -> dict:
    deadline = time.monotonic() + timeout
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
            last_error = exc
            time.sleep(1)
    raise RuntimeError(f"等待 {url} 超时：{last_error}")


def wait_tcp(host: str, port: int, timeout: float = 60.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection((host, port), timeout=2):
                return
        except OSError:
            time.sleep(1)
    raise RuntimeError(f"等待 {host}:{port} 监听超时")


def post_json(url: str, payload: dict, api_key: str | None = None) -> tuple[int, dict]:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Content-Type": "application/json; charset=utf-8"},
    )
    if api_key:
        request.add_header("X-API-Key", api_key)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def assert_true(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"  ✓ {message}")


def get_json(url: str, api_key: str | None = None) -> tuple[int, dict]:
    request = urllib.request.Request(url, method="GET")
    if api_key:
        request.add_header("X-API-Key", api_key)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def build(docker: str, target: str, image: str) -> None:
    run(
        [
            docker,
            "build",
            "--target",
            target,
            "--build-arg",
            "APP_VERSION=0.32.0",
            "-t",
            image,
            ".",
        ]
    )


def start_api(docker: str, port: int, key_dir: Path) -> None:
    run(
        [
            docker,
            "run",
            "-d",
            "--rm",
            "--name",
            API_CONTAINER,
            "-p",
            f"127.0.0.1:{port}:8000",
            "-v",
            f"{key_dir}:/run/secrets:ro",
            "-e",
            f"API_KEY={API_KEY}",
            "-e",
            "AUDIT_LOG_PATH=/tmp/audit.jsonl",
            "-e",
            "AUDIT_MAX_BYTES=400",
            "-e",
            "AUDIT_ANCHOR_PATH=/tmp/audit_anchor.json",
            "-e",
            "AUDIT_SIGNING_PRIVATE_KEY_PATH=/run/secrets/audit_signing_private.pem",
            "-e",
            "AUDIT_RETENTION_AUTO_CONTROL_PATH=/tmp/audit-auto-control.json",
            "-e",
            "AUDIT_RETENTION_AUTO_CONTROL_ANCHOR_PATH=/tmp/audit-auto-control.anchor.jsonl",
            "-e",
            "AUDIT_RETENTION_AUTO_CONTROL_WITNESS_PATH=/tmp/audit-auto-control.witness.jsonl",
            "-e",
            "RATE_LIMIT_PER_MINUTE=0",
            "-e",
            "RATE_LIMIT_BACKEND=sqlite",
            "-e",
            "RATE_LIMIT_DB_PATH=/tmp/rate-limit.sqlite3",
            API_IMAGE,
        ],
        capture=True,
    )


def generate_smoke_signing_key(
    key_dir: Path, stem: str = "audit_signing"
) -> tuple[Path, str]:
    """生成一次性 Ed25519 冒烟密钥，返回 (公钥路径, 期望 key_id)。"""
    private_key = Ed25519PrivateKey.generate()
    private_file = key_dir / f"{stem}_private.pem"
    public_file = key_dir / f"{stem}_public.pem"
    private_file.write_bytes(
        private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    public_key = private_key.public_key()
    public_file.write_bytes(
        public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    )
    raw_public = public_key.public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    if os.name != "nt":
        os.chmod(key_dir, 0o755)
        os.chmod(private_file, 0o644)
        os.chmod(public_file, 0o644)
    key_id = f"ed25519:{hashlib.sha256(raw_public).hexdigest()[:16]}"
    return public_file, key_id


def start_mcp(docker: str, port: int) -> None:
    run(
        [
            docker,
            "run",
            "-d",
            "--rm",
            "--name",
            MCP_CONTAINER,
            "-p",
            f"127.0.0.1:{port}:8001",
            "-e",
            "MCP_TRANSPORT=streamable-http",
            "-e",
            "MCP_HOST=0.0.0.0",
            "-e",
            "MCP_PORT=8001",
            "-e",
            "RATE_LIMIT_BACKEND=sqlite",
            "-e",
            "RATE_LIMIT_DB_PATH=/tmp/rate-limit.sqlite3",
            MCP_IMAGE,
        ],
        capture=True,
    )


def cleanup(docker: str) -> None:
    for name in (API_CONTAINER, MCP_CONTAINER):
        subprocess.run(
            [docker, "rm", "-f", name],
            cwd=ROOT,
            text=True,
            capture_output=True,
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--skip-mcp", action="store_true", help="只测 REST API")
    args = parser.parse_args()

    docker = find_docker()
    run([docker, "info", "--format", "{{.ServerVersion}}"])

    api_port = free_port()
    key_dir = Path(tempfile.mkdtemp(prefix="ec-smoke-key-"))
    try:
        public_file, expected_key_id = generate_smoke_signing_key(key_dir)
        print("\n[1/4] 构建 api 镜像")
        build(docker, "api", API_IMAGE)

        print("\n[2/4] 启动 REST 容器")
        start_api(docker, api_port, key_dir)
        base = f"http://127.0.0.1:{api_port}"

        health = wait_http(f"{base}/healthz")
        assert_true(health["status"] == "ok", "healthz status=ok")
        assert_true(health["service_version"] == "0.32.0", "版本 0.32.0")
        assert_true(health["rule_version"] == "v1.7", "规则 v1.7")
        assert_true(health["groups"] == 24 and health["keywords"] == 385, "24 类 / 385 词")
        assert_true(
            health["audit"]["enabled"] is True and health["audit"]["healthy"] is True,
            "healthz 审计状态健康",
        )
        assert_true(
            health["rate_limit"]["backend"] == "sqlite"
            and health["rate_limit"]["healthy"] is True,
            "healthz SQLite 限流状态健康",
        )
        assert_true(
            health["auth"]["source"] == "env"
            and health["auth"]["healthy"] is True
            and health["auth"]["keys"] == 1
            and health["auth"]["active"] == 1
            and health["auth"]["expired"] == 0,
            "healthz API Key 存储状态健康",
        )
        ready = wait_http(f"{base}/readyz")
        assert_true(
            ready["status"] == "ready"
            and ready["checks"] == {
                "rules": "ok",
                "audit": "ok",
                "rate_limit": "ok",
                "auth": "ok",
            },
            "/readyz 规则、审计、限流与鉴权检查通过",
        )
        with urllib.request.urlopen(f"{base}/healthz", timeout=10) as response:
            assert_true("Server" not in response.headers, "API 关闭默认 Server 头")

        status, body = post_json(
            f"{base}/api/v1/ecommerce/compliance/check",
            {"text": "这款面霜七天根治皱纹，全网最低价"},
        )
        assert_true(status == 401 and body["code"] == 1004, "无 key 返回 401 / 1004")

        status, body = post_json(
            f"{base}/api/v1/ecommerce/compliance/check",
            {"text": "这款面霜七天根治皱纹，全网最低价", "options": {"industry": "cosmetics"}},
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "带 key 检测成功")
        assert_true(body["data"]["risk_level"] == "high", "样例判定 high")

        status, body = post_json(
            f"{base}/api/v1/ecommerce/compliance/check/batch",
            {"texts": ["这款面霜七天根治皱纹", "这款杯子容量 500 毫升"]},
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["data"]["total"] == 2, "批量检测 2 条")

        status, body = get_json(
            f"{base}/api/v1/audit/summary",
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "审计摘要接口可用")
        assert_true(body["data"]["total"] == 2, "审计记录 2 次成功检测")

        status, body = get_json(
            f"{base}/api/v1/audit/status",
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "审计运行时状态接口可用")
        audit_status = body["data"]
        assert_true(audit_status["enabled"] is True and audit_status["healthy"] is True, "审计运行时健康")
        assert_true(
            audit_status["signing_configured"] is True
            and audit_status["signature_algorithm"] == "ed25519"
            and audit_status["signing_key_id"] == expected_key_id,
            "Ed25519 签名已加载且 key_id 正确",
        )
        assert_true(
            audit_status["trusted_public_key_count"] == 0 and audit_status["trusted_key_ids"] == [],
            "未配置轮换公钥时 trusted_public_key_count=0",
        )
        assert_true(
            audit_status["revoked_key_count"] == 0 and audit_status["revoked_key_ids"] == [],
            "未配置吊销密钥时 revoked_key_count=0",
        )
        assert_true(
            audit_status["revocation_list_configured"] is False
            and audit_status["revocation_list_version"] is None
            and audit_status["revocation_list_load_count"] == 0
            and audit_status["revocation_list_error"] is None,
            "未配置签名吊销列表时版本/加载计数为空",
        )
        assert_true(
            audit_status["anchor_history_configured"] is False,
            "未配置锚点历史链时 anchor_history_configured=false",
        )
        assert_true(
            audit_status["startup_verify_enabled"] is True
            and audit_status["startup_verify_performed"] is True
            and audit_status["startup_verify_valid"] is True
            and audit_status["startup_verify_error"] is None
            and audit_status["startup_verify_checked_lines"] == 0
            and audit_status["startup_verify_segments"] == 0,
            "启动期审计链预检已启用并完成（容器初始空日志）",
        )
        assert_true(
            audit_status["min_free_bytes"] == 67108864
            and audit_status["startup_disk_checked"] is True
            and isinstance(audit_status["startup_disk_free_bytes"], int)
            and audit_status["startup_disk_low"] is False
            and isinstance(audit_status["disk_free_bytes"], int)
            and audit_status["disk_low"] is False,
            "启动期审计存储空间检查完成并暴露剩余空间与保留阈值",
        )
        assert_true(
            audit_status["fsync_enabled"] is True,
            "启动期审计写入落盘耐久（AUDIT_FSYNC）默认开启并暴露状态",
        )
        assert_true(
            audit_status["dir_fsync_enabled"] is True,
            "POSIX 容器内审计父目录 fsync 默认启用并暴露状态",
        )
        assert_true(
            audit_status["retention_segments"] == 0
            and audit_status["retention_max_bytes"] == 0
            and audit_status["retention_max_age_seconds"] == 0
            and audit_status["retention_enabled"] is False
            and audit_status["retention_manifest_configured"] is True
            and audit_status["retention_manifest_exists"] is False
            and isinstance(audit_status["retention_retained_bytes"], int)
            and audit_status["retention_retained_bytes"] >= 0
            and audit_status["retention_over_budget"] is False
            and audit_status["retention_over_age"] is False
            and audit_status["retention_pruned_segments"] == 0
            and audit_status["retention_pruned_bytes"] == 0
            and audit_status["retention_error"] is None
            and audit_status["startup_retention_checked"] is True
            and audit_status["startup_retention_pruned_segments"] == 0
            and audit_status["startup_retention_pruned_bytes"] == 0
            and audit_status["startup_retention_manifest_updated"] is False
            and audit_status["startup_retention_error"] is None,
            "未启用保留策略时状态默认关闭且不生成保留清单",
        )
        assert_true(
            audit_status["auto_retention_enabled"] is False
            and audit_status["auto_retention_interval_seconds"] == 0
            and audit_status["auto_retention_scheduler_expected"] is False
            and audit_status["auto_retention_scheduler_running"] is False
            and audit_status["auto_retention_scheduler_degraded"] is False
            and audit_status["auto_retention_scheduler_started_at"] is None
            and audit_status["auto_retention_overdue"] is False
            and audit_status["auto_retention_overdue_grace_seconds"] == 300
            and audit_status["auto_retention_lock_timeout_seconds"] == 30
            and audit_status["auto_retention_jitter_seconds"] == 0
            and audit_status["auto_retention_backoff_max_seconds"] == 0
            and audit_status["auto_retention_next_delay_seconds"] is None
            and audit_status["auto_retention_last_jitter_seconds"] is None
            and audit_status["auto_retention_backoff_active"] is False
            and audit_status["auto_retention_history_size"] == 20
            and audit_status["auto_retention_recent_runs"] == []
            and audit_status["auto_retention_recoveries"] == 0
            and audit_status["auto_retention_last_failure_at"] is None
            and audit_status["auto_retention_last_failure_error"] is None
            and audit_status["auto_retention_paused"] is False
            and audit_status["auto_retention_paused_at"] is None
            and audit_status["auto_retention_last_resumed_at"] is None
            and audit_status["auto_retention_pauses"] == 0
            and audit_status["auto_retention_resumes"] == 0
            and audit_status["auto_retention_control_shared"] is True
            and audit_status["auto_retention_control_sequence"] == 0
            and audit_status["auto_retention_control_sync_errors"] == 0
            and audit_status["auto_retention_control_last_sync_error"] is None
            and audit_status["auto_retention_control_signature_required"] is True
            and audit_status["auto_retention_control_signed"] is False
            and audit_status["auto_retention_control_signature_key_id"] is None
            and audit_status["auto_retention_control_anchor_configured"] is True
            and audit_status["auto_retention_control_anchor_sequence"] == 0
            and audit_status["auto_retention_control_anchor_hash"] is None
            and audit_status["auto_retention_control_anchor_entries"] == 0
            and audit_status["auto_retention_control_witness_configured"] is True
            and audit_status["auto_retention_control_witness_sequence"] == 0
            and audit_status["auto_retention_control_witness_hash"] is None
            and audit_status["auto_retention_control_witness_entries"] == 0
            and audit_status["auto_retention_control_witness_pin_configured"] is False
            and audit_status["auto_retention_control_witness_pin_sequence"] == 0
            and audit_status["auto_retention_control_witness_pin_hash"] is None
            and audit_status["auto_retention_control_witness_pin_entries"] == 0
            and audit_status["auto_retention_control_witness_pin_lag_entries"] == 0
            and audit_status["auto_retention_lock_timeouts"] == 0
            and audit_status["auto_retention_last_lock_wait_seconds"] is None
            and audit_status["auto_retention_last_crypto_lock_wait_seconds"] is None
            and audit_status["auto_retention_last_instance_lock_wait_seconds"] is None
            and audit_status["auto_retention_last_file_lock_wait_seconds"] is None
            and audit_status["auto_retention_last_started_at"] is None
            and audit_status["auto_retention_last_duration_seconds"] is None
            and audit_status["auto_retention_next_run_at"] is None
            and audit_status["auto_retention_runs"] == 0
            and audit_status["auto_retention_failures"] == 0
            and audit_status["auto_retention_consecutive_failures"] == 0
            and audit_status["auto_retention_checked"] is False
            and audit_status["auto_retention_checked_at"] is None
            and audit_status["auto_retention_succeeded_at"] is None
            and audit_status["auto_retention_changed"] is False
            and audit_status["auto_retention_pruned_segments"] == 0
            and audit_status["auto_retention_pruned_bytes"] == 0
            and audit_status["auto_retention_manifest_updated"] is False
            and audit_status["auto_retention_manifest_updates"] == 0
            and audit_status["auto_retention_error"] is None,
            "未配置周期自动对账时间隔时调度默认关闭且不启动线程",
        )
        assert_true(
            audit_status["records_written"] == 2 and audit_status["write_failures"] == 0,
            "审计写入计数 2 且无失败",
        )
        status, body = get_json(
            f"{base}/api/v1/audit/retention/plan",
            api_key=API_KEY,
        )
        plan_data = body.get("data") if isinstance(body, dict) else None
        assert_true(
            status == 200
            and body["code"] == 0
            and isinstance(plan_data, dict)
            and plan_data["available"] is True
            and plan_data["manifest_exists"] is False
            and plan_data["keep_segments"] == plan_data["disk_segments"]
            and plan_data["prune_segments"] == []
            and plan_data["manifest_update_required"] is False,
            "只读审计保留计划预览接口可用且默认无归档段",
        )
        assert_true(
            audit_status["anchor_writes"] == 2 and audit_status["anchor_failures"] == 0,
            "锚点写入计数 2 且无失败",
        )
        reconcile_req = urllib.request.Request(
            f"{base}/api/v1/audit/retention/reconcile",
            method="POST",
        )
        reconcile_req.add_header("X-API-Key", API_KEY)
        with urllib.request.urlopen(reconcile_req, timeout=10) as response:
            reconcile_body = json.loads(response.read().decode("utf-8"))
        reconcile_data = reconcile_body.get("data") if isinstance(reconcile_body, dict) else None
        assert_true(
            reconcile_body.get("code") == 0
            and isinstance(reconcile_data, dict)
            and reconcile_data.get("available") is True
            and reconcile_data.get("changed") is False
            and reconcile_data.get("manifest_updated") is False
            and reconcile_data.get("pruned_segments") == 0
            and isinstance(reconcile_data.get("before_plan"), dict)
            and isinstance(reconcile_data.get("after_plan"), dict),
            "运行时审计保留对账接口可用且默认保留策略关闭时为空操作",
        )
        pause_status, pause_body = post_json(
            f"{base}/api/v1/audit/retention/auto/pause", {}, API_KEY
        )
        resume_status, resume_body = post_json(
            f"{base}/api/v1/audit/retention/auto/resume", {}, API_KEY
        )
        assert_true(
            pause_status == 409
            and pause_body.get("code") == 1011
            and "not enabled" in str(pause_body.get("msg"))
            and resume_status == 409
            and resume_body.get("code") == 1011
            and "not enabled" in str(resume_body.get("msg")),
            "默认关闭自动调度时暂停/恢复接口返回 409/1011",
        )
        metrics_req = urllib.request.Request(f"{base}/metrics")
        metrics_req.add_header("X-API-Key", API_KEY)
        with urllib.request.urlopen(metrics_req, timeout=10) as response:
            metrics_text = response.read().decode("utf-8")
        assert_true(
            "ecommerce_compliance_audit_records_written_total 2" in metrics_text,
            "/metrics 暴露审计写入计数",
        )
        assert_true(
            'ecommerce_compliance_http_responses_total{status="200"}' in metrics_text,
            "/metrics 按状态码暴露 HTTP 响应计数",
        )
        assert_true(
            "ecommerce_compliance_audit_healthy 1" in metrics_text
            and "ecommerce_compliance_audit_fail_closed 0" in metrics_text,
            "/metrics 暴露审计健康与失败关闭开关",
        )
        assert_true(
            "ecommerce_compliance_audit_signing_configured 1" in metrics_text,
            "/metrics 暴露 Ed25519 签名配置",
        )
        assert_true(
            "ecommerce_compliance_audit_trusted_public_keys 0" in metrics_text,
            "/metrics 暴露可信轮换公钥数量",
        )
        assert_true(
            "ecommerce_compliance_audit_revoked_keys 0" in metrics_text,
            "/metrics 暴露已吊销签名密钥数量",
        )
        assert_true(
            "ecommerce_compliance_audit_revocation_list_configured 0" in metrics_text
            and "ecommerce_compliance_audit_revocation_list_version 0" in metrics_text
            and "ecommerce_compliance_audit_revocation_list_loads_total 0" in metrics_text,
            "/metrics 暴露签名吊销列表配置与加载计数",
        )
        assert_true(
            "ecommerce_compliance_audit_anchor_history_configured 0" in metrics_text,
            "/metrics 暴露锚点历史链开关（默认 0）",
        )
        assert_true(
            "ecommerce_compliance_audit_startup_verify_enabled 1" in metrics_text
            and "ecommerce_compliance_audit_startup_verify_valid 1" in metrics_text,
            "/metrics 暴露启动期审计链预检状态",
        )
        assert_true(
            "ecommerce_compliance_audit_disk_min_free_bytes 67108864" in metrics_text
            and "ecommerce_compliance_audit_disk_low 0" in metrics_text
            and "ecommerce_compliance_audit_disk_free_bytes " in metrics_text,
            "/metrics 暴露审计存储剩余空间、保留阈值与低磁盘标记",
        )
        assert_true(
            "ecommerce_compliance_audit_fsync_enabled 1" in metrics_text,
            "/metrics 暴露审计写入落盘耐久（AUDIT_FSYNC）开关",
        )
        assert_true(
            "ecommerce_compliance_audit_dir_fsync_enabled 1" in metrics_text,
            "/metrics 暴露审计父目录 fsync 开关",
        )
        assert_true(
            "ecommerce_compliance_audit_retention_segments 0" in metrics_text
            and "ecommerce_compliance_audit_retention_max_bytes 0" in metrics_text
            and "ecommerce_compliance_audit_retention_max_age_seconds 0" in metrics_text
            and "ecommerce_compliance_audit_retention_retained_bytes " in metrics_text
            and "ecommerce_compliance_audit_retention_over_budget 0" in metrics_text
            and "ecommerce_compliance_audit_retention_over_age 0" in metrics_text
            and "ecommerce_compliance_audit_retention_pruned_segments_total 0" in metrics_text
            and "ecommerce_compliance_audit_retention_pruned_bytes_total 0" in metrics_text
            and "ecommerce_compliance_audit_startup_retention_checked 1" in metrics_text
            and "ecommerce_compliance_audit_startup_retention_pruned_segments 0" in metrics_text
            and "ecommerce_compliance_audit_startup_retention_pruned_bytes 0" in metrics_text
            and "ecommerce_compliance_audit_startup_retention_manifest_updated 0" in metrics_text,
            "/metrics 暴露审计归档保留策略配置、年龄标记、启动收敛与清理计数",
        )
        assert_true(
            "ecommerce_compliance_audit_manual_retention_checked 1" in metrics_text
            and "ecommerce_compliance_audit_manual_retention_pruned_segments 0" in metrics_text
            and "ecommerce_compliance_audit_manual_retention_pruned_bytes 0" in metrics_text
            and "ecommerce_compliance_audit_manual_retention_manifest_updated 0" in metrics_text,
            "/metrics 暴露运行时手动保留对账状态、裁剪计数与清单更新标记",
        )
        assert_true(
            "ecommerce_compliance_audit_auto_retention_enabled 0" in metrics_text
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
            and "ecommerce_compliance_audit_auto_retention_control_signature_required 1" in metrics_text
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
            and "ecommerce_compliance_audit_auto_retention_consecutive_failures 0" in metrics_text
            and "ecommerce_compliance_audit_auto_retention_pruned_segments 0" in metrics_text
            and "ecommerce_compliance_audit_auto_retention_pruned_bytes 0" in metrics_text
            and "ecommerce_compliance_audit_auto_retention_manifest_updates_total 0" in metrics_text
            and "ecommerce_compliance_audit_auto_retention_last_manifest_updated 0" in metrics_text,
            "/metrics 暴露审计保留周期自动对账开关、调度状态与自动清理计数",
        )
        assert_true(
            'ecommerce_compliance_rate_limit_backend_info{backend="sqlite"} 1' in metrics_text
            and "ecommerce_compliance_rate_limit_healthy 1" in metrics_text,
            "/metrics 暴露 SQLite 限流后端与健康状态",
        )
        assert_true(
            "ecommerce_compliance_rate_limit_rejections_total 0" in metrics_text
            and "ecommerce_compliance_rate_limit_store_errors_total 0" in metrics_text,
            "/metrics 暴露限流拒绝与存储错误计数",
        )
        assert_true(
            'ecommerce_compliance_auth_source_info{source="env"} 1' in metrics_text
            and "ecommerce_compliance_auth_healthy 1" in metrics_text
            and "ecommerce_compliance_auth_file_configured 0" in metrics_text
            and "ecommerce_compliance_auth_keys 1" in metrics_text
            and "ecommerce_compliance_auth_active_keys 1" in metrics_text
            and "ecommerce_compliance_auth_expired_keys 0" in metrics_text
            and "ecommerce_compliance_auth_reloads_total 0" in metrics_text
            and "ecommerce_compliance_auth_reload_errors_total 0" in metrics_text
            and "ecommerce_compliance_auth_store_errors_total 0" in metrics_text,
            "/metrics 暴露 API Key 存储状态与重载计数",
        )

        status, body = get_json(
            f"{base}/api/v1/audit/verify",
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "审计哈希链校验接口可用")
        assert_true(body["data"]["valid"] is True, "审计哈希链完整")
        assert_true(body["data"]["chained_entries"] == 2, "校验 2 条哈希链记录")
        assert_true(body["data"]["segment_count"] == 2, "AUDIT_MAX_BYTES=400 触发 2 段轮转")
        retention_report = body["data"].get("retention") or {}
        assert_true(
            retention_report.get("configured") is False
            and retention_report.get("policy_segments") == 0
            and retention_report.get("manifest_exists") is False
            and retention_report.get("valid") is None
            and retention_report.get("reason") == "disabled",
            "审计校验报告标明保留策略默认关闭",
        )
        anchor = body["data"]["anchor"]
        assert_true(anchor["configured"] is True and anchor["exists"] is True, "链头锚点已生成")
        assert_true(anchor["valid"] is True and anchor["seq"] == 2, "链头锚点 seq 与链尾一致")
        assert_true(anchor["head_hash"] == body["data"]["head_hash"], "链头锚点 head_hash 一致")
        assert_true(
            anchor.get("signature_algorithm") == "ed25519"
            and anchor.get("key_id") == expected_key_id
            and anchor.get("public_key") is not None,
            "链头锚点使用 Ed25519 签名并携带公钥",
        )
        anchor_history = body["data"]["anchor_history"]
        assert_true(
            anchor_history["configured"] is False
            and anchor_history["valid"] is None
            and anchor_history["reason"] == "disabled",
            "未配置锚点历史链时 verify 返回 disabled",
        )
        verified_head = body["data"]["head_hash"]

        status, body = get_json(
            f"{base}/api/v1/audit/entries?limit=1",
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "审计明细检索接口可用")
        entries = body["data"]
        assert_true(entries["total"] == 2, "审计明细总数 2 条")
        assert_true(entries["returned"] == 1 and entries["has_more"] is True, "审计明细分页正确")
        assert_true(entries["items"][0]["endpoint"] == "batch", "审计明细最新在前")

        status, body = get_json(
            f"{base}/api/v1/audit/export",
            api_key=API_KEY,
        )
        assert_true(status == 200 and body["code"] == 0, "审计证据包导出接口可用")
        export_bundle = body["data"]
        export_manifest = export_bundle["manifest"]
        assert_true(export_bundle["bundle_version"] == 1, "证据包 bundle_version=1")
        assert_true(export_manifest["algorithm"] == "sha256", "未配置 HMAC 时链算法为 sha256")
        assert_true(
            export_manifest.get("signature_algorithm") == "ed25519"
            and export_manifest.get("key_id") == expected_key_id
            and isinstance(export_manifest.get("signature"), str),
            "未配置 HMAC 时 manifest 使用 Ed25519 非对称签名",
        )
        assert_true(export_manifest.get("public_key") is not None, "manifest 暴露 Ed25519 公钥")
        assert_true(
            anchor.get("public_key") == export_manifest.get("public_key"),
            "锚点公钥与 manifest 公钥一致",
        )
        assert_true(
            export_manifest["checked_lines"] == 2 and export_manifest["chained_entries"] == 2,
            "证据包计数与链记录一致",
        )
        assert_true(export_manifest["last_seq"] == 2, "证据包 last_seq=2")
        assert_true(export_manifest["head_hash"] == verified_head, "证据包链头与 verify 一致")
        assert_true(len(export_bundle["entries"]) == 2, "证据包包含 2 条完整条目")
        assert_true(
            all("text" not in item and "text_sha256" in item for item in export_bundle["entries"]),
            "证据包不落原文",
        )
        smoke_evidence = export_bundle.get("anchor_evidence")
        assert_true(
            isinstance(smoke_evidence, dict)
            and smoke_evidence.get("anchor_configured") is True
            and isinstance(smoke_evidence.get("anchor"), dict)
            and smoke_evidence["anchor"].get("seq") == 2
            and smoke_evidence.get("history_configured") is False,
            "证据包 anchor_evidence 含当前锚点原始证据（未配置历史链）",
        )
        status, checkpoint_body = get_json(
            f"{base}/api/v1/audit/checkpoint",
            api_key=API_KEY,
        )
        assert_true(
            status == 200 and checkpoint_body["code"] == 0,
            "审计链头检查点接口可用",
        )
        checkpoint = checkpoint_body["data"]
        assert_true(
            checkpoint.get("checkpoint_version") == 1
            and checkpoint.get("chained_entries") == 2
            and checkpoint.get("checked_lines") == 2
            and checkpoint.get("last_seq") == 2
            and checkpoint.get("head_hash") == verified_head
            and checkpoint.get("invalid_entries") == 0,
            "检查点链头/计数与 verify 一致",
        )
        assert_true(
            checkpoint.get("signature_algorithm") == "ed25519"
            and checkpoint.get("key_id") == expected_key_id
            and isinstance(checkpoint.get("signature"), str)
            and "PRIVATE KEY" not in json.dumps(checkpoint),
            "检查点使用 Ed25519 签名且不泄露私钥",
        )
        with tempfile.TemporaryDirectory() as tmp:
            bundle_path = Path(tmp) / "audit-bundle-response.json"
            bundle_path.write_text(
                json.dumps(body, ensure_ascii=False), encoding="utf-8"
            )
            checkpoint_path = Path(tmp) / "audit-checkpoint-response.json"
            checkpoint_path.write_text(
                json.dumps(checkpoint_body, ensure_ascii=False), encoding="utf-8"
            )
            verifier = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "verify_audit_bundle.py"),
                    "--bundle",
                    str(bundle_path),
                    "--checkpoint",
                    str(checkpoint_path),
                    "--require-signed-checkpoint",
                    "--public-key",
                    str(public_file),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(verifier.returncode == 0, "离线验签脚本通过 Ed25519 导出证据包")
            verifier_report = json.loads(verifier.stdout)
            assert_true(
                verifier_report.get("manifest_signature") == "valid"
                and verifier_report.get("signature_algorithm") == "ed25519"
                and verifier_report.get("trusted_key_count") == 1,
                "离线验签结果标记 Ed25519 签名有效",
            )
            smoke_anchor_check = verifier_report.get("anchor_check")
            assert_true(
                isinstance(smoke_anchor_check, dict)
                and smoke_anchor_check.get("provided") is True
                and smoke_anchor_check.get("anchor_valid") is True
                and smoke_anchor_check.get("anchor_reason") == "ok"
                and smoke_anchor_check.get("anchor_seq") == 2
                and smoke_anchor_check.get("history_valid") is None
                and smoke_anchor_check.get("history_reason") == "disabled",
                "离线 anchor_check 重放 Ed25519 锚点签名通过",
            )
            smoke_checkpoint_check = verifier_report.get("checkpoint_check")
            assert_true(
                isinstance(smoke_checkpoint_check, dict)
                and smoke_checkpoint_check.get("provided") is True
                and smoke_checkpoint_check.get("valid") is True
                and smoke_checkpoint_check.get("reason") == "ok"
                and smoke_checkpoint_check.get("signature_valid") is True
                and smoke_checkpoint_check.get("checkpoint_last_seq") == 2
                and smoke_checkpoint_check.get("matched_head_hash") == verified_head,
                "离线 checkpoint_check 验签并匹配链头",
            )

            stream_request = urllib.request.Request(
                f"{base}/api/v1/audit/export/stream",
                method="GET",
                headers={"X-API-Key": API_KEY},
            )
            with urllib.request.urlopen(stream_request, timeout=15) as stream_response:
                stream_status = stream_response.status
                stream_ctype = stream_response.headers.get("Content-Type", "")
                stream_version = stream_response.headers.get("X-Audit-Stream-Version")
                stream_bytes = stream_response.read()
            assert_true(
                stream_status == 200
                and stream_ctype.startswith("application/x-ndjson")
                and stream_version == "1",
                "流式审计导出接口返回 NDJSON",
            )
            stream_path = Path(tmp) / "audit-export-stream.ndjson"
            stream_path.write_bytes(stream_bytes)
            stream_verifier = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "verify_audit_bundle.py"),
                    "--bundle-stream",
                    str(stream_path),
                    "--checkpoint",
                    str(checkpoint_path),
                    "--require-signed-checkpoint",
                    "--public-key",
                    str(public_file),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(stream_verifier.returncode == 0, "离线验签脚本流式校验通过 Ed25519 NDJSON 导出")
            stream_report = json.loads(stream_verifier.stdout)
            assert_true(
                stream_report.get("valid") is True
                and stream_report.get("stream_complete") is True
                and stream_report.get("entry_count") == 2
                and stream_report.get("last_seq") == 2
                and stream_report.get("head_hash") == verified_head
                and stream_report.get("checkpoint_check", {}).get("valid") is True,
                "流式校验报告计数与检查点匹配且标记完整",
            )

            witness_public_file, witness_key_id = generate_smoke_signing_key(
                key_dir, "witness_signing"
            )
            witness_private_file = key_dir / "witness_signing_private.pem"
            archive_primary = Path(tmp) / "audit-archive-primary"
            archive_mirror = Path(tmp) / "audit-archive-mirror"
            archive_anchor = Path(tmp) / "audit-witness-anchor.json"
            missing_anchor_run = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--url",
                    base,
                    "--api-key",
                    API_KEY,
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-signing-key",
                    str(witness_private_file),
                    "--witness-anchor",
                    str(archive_anchor),
                    "--witness-history-max-records",
                    "1",
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(
                missing_anchor_run.returncode == 2
                and "witness anchor missing" in missing_anchor_run.stderr
                and "--witness-anchor-bootstrap" in missing_anchor_run.stderr
                and not archive_anchor.exists()
                and not archive_primary.exists()
                and not archive_mirror.exists(),
                "锚点缺失默认失败关闭且不创建锚点或归档",
            )
            collector_run = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--url",
                    base,
                    "--api-key",
                    API_KEY,
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-signing-key",
                    str(witness_private_file),
                    "--witness-anchor",
                    str(archive_anchor),
                    "--witness-anchor-bootstrap",
                    "--witness-history-max-records",
                    "1",
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(
                collector_run.returncode == 0,
                "检查点采集器写入双副本并签发独立见证",
            )
            collector_summary = json.loads(collector_run.stdout)
            assert_true(
                collector_summary.get("status") == "stored"
                and collector_summary.get("archive_seq") == 1
                and collector_summary.get("witness", {}).get("present") is True
                and collector_summary.get("witness", {}).get("witness_version") == 2
                and collector_summary.get("witness", {}).get("witness_seq") == 1
                and collector_summary.get("witness", {}).get("history_count") == 1
                and collector_summary.get("witness", {}).get("witness_key_id")
                == witness_key_id
                and collector_summary.get("witness", {}).get("anchors_signed") is True
                and collector_summary.get("witness", {}).get("anchors_created")
                == [str(archive_anchor)]
                and collector_summary.get("witness", {}).get("anchor_bootstrap") is True
                and collector_summary.get("witness", {}).get("anchor_signature_key_id")
                == witness_key_id
                and "PRIVATE KEY" not in collector_run.stdout,
                "采集器见证摘要包含 v2 历史链、签名锚点与独立 key_id 且不泄露私钥",
            )
            primary_history = archive_primary / "witness_history.jsonl"
            mirror_history = archive_mirror / "witness_history.jsonl"
            anchor_doc = json.loads(archive_anchor.read_text(encoding="utf-8"))
            assert_true(
                primary_history.is_file()
                and mirror_history.is_file()
                and primary_history.read_bytes() == mirror_history.read_bytes()
                and len(primary_history.read_text(encoding="utf-8").splitlines()) == 1
                and anchor_doc.get("anchor_version") == 1
                and anchor_doc.get("anchor_signature_version") == 1
                and anchor_doc.get("witness_key_id") == witness_key_id
                and anchor_doc.get("witness_public_key")
                and anchor_doc.get("signature")
                and anchor_doc.get("witness_seq") == 1
                and anchor_doc.get("witness_hash")
                == collector_summary.get("witness", {}).get("witness_hash"),
                "双副本见证历史一致且已签名外部回滚锚点写入 seq1",
            )
            witness_verify = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                    "--witness-anchor",
                    str(archive_anchor),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(witness_verify.returncode == 0, "归档见证离线校验通过")
            witness_report = json.loads(witness_verify.stdout)
            assert_true(
                witness_report.get("valid") is True
                and witness_report.get("witness_verified") is True
                and witness_report.get("witness_version") == 2
                and witness_report.get("witness_seq") == 1
                and witness_report.get("witness_key_id") == witness_key_id
                and witness_report.get("witness_history_verified") is True
                and witness_report.get("witness_history_count") == 1
                and witness_report.get("witness_history_consistent") is True
                and witness_report.get("witness_anchor_verified") is True
                and witness_report.get("witness_anchor_count") == 1
                and witness_report.get("witness_anchor_consistent") is True
                and witness_report.get("witness_anchor_signed") is True
                and witness_report.get("witness_anchor_signature_verified") is True
                and witness_report.get("witness_anchor_signature_key_ids")
                == [witness_key_id]
                and witness_report.get("mirrors_consistent") is True
                and all(
                    item.get("witness_verified") is True
                    and item.get("witness_history_verified") is True
                    and item.get("witness_anchor_signature_verified") is True
                    for item in witness_report.get("archives", [])
                ),
                "多副本归档见证历史链与已签名外部锚点校验报告完整",
            )
            good_anchor_bytes = archive_anchor.read_bytes()
            tampered_anchor = dict(anchor_doc)
            tampered_anchor["updated_at"] = "2000-01-01T00:00:00Z"
            archive_anchor.write_text(
                json.dumps(tampered_anchor, ensure_ascii=False), encoding="utf-8"
            )
            anchor_tampered = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                    "--witness-anchor",
                    str(archive_anchor),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(anchor_tampered.returncode == 1, "篡改已签名锚点后离线校验失败")
            anchor_tampered_report = json.loads(anchor_tampered.stdout)
            assert_true(
                anchor_tampered_report.get("valid") is False
                and anchor_tampered_report.get("witness_anchor_signature_verified")
                is False
                and any(
                    "witness anchor signature invalid" in item
                    for item in anchor_tampered_report.get("errors", [])
                ),
                "锚点签名篡改被失败关闭检出",
            )
            archive_anchor.write_bytes(good_anchor_bytes)
            witness_path = archive_primary / "witness.json"
            good_witness_bytes = witness_path.read_bytes()
            tampered_witness = json.loads(witness_path.read_text(encoding="utf-8"))
            tampered_witness["signature"] = base64.b64encode(b"x" * 64).decode("ascii")
            witness_path.write_text(
                json.dumps(tampered_witness, ensure_ascii=False), encoding="utf-8"
            )
            witness_tampered = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(witness_tampered.returncode == 1, "篡改见证签名后离线校验失败")
            witness_tampered_report = json.loads(witness_tampered.stdout)
            assert_true(
                witness_tampered_report.get("valid") is False
                and any(
                    "witness signature invalid" in item
                    for item in witness_tampered_report.get("errors", [])
                ),
                "见证签名篡改被失败关闭检出",
            )
            witness_path.write_bytes(good_witness_bytes)

            # 第二次高风险请求推进审计链，采集器按阈值 1 封存 seq1 并生成段清单
            status, body = post_json(
                f"{base}/api/v1/ecommerce/compliance/check",
                {"text": "全网最低价，最后一天"},
                api_key=API_KEY,
            )
            assert_true(
                status == 200 and body.get("code") == 0,
                "分段演进取证请求成功",
            )
            segmented_collector = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--url",
                    base,
                    "--api-key",
                    API_KEY,
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-signing-key",
                    str(witness_private_file),
                    "--witness-anchor",
                    str(archive_anchor),
                    "--witness-history-max-records",
                    "1",
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            if segmented_collector.returncode != 0:
                print(
                    f"segmented_collector rc={segmented_collector.returncode} "
                    f"stderr={segmented_collector.stderr!r} stdout={segmented_collector.stdout!r}",
                    file=sys.stderr,
                )
            assert_true(
                segmented_collector.returncode == 0,
                "分段阈值触发后采集器成功封存历史段",
            )
            segmented_summary = json.loads(segmented_collector.stdout)
            segmented_witness = segmented_summary.get("witness", {})
            assert_true(
                segmented_summary.get("status") == "stored"
                and segmented_summary.get("archive_seq") == 2
                and segmented_witness.get("witness_seq") == 2
                and segmented_witness.get("history_count") == 2
                and segmented_witness.get("history_manifest_present") is True
                and segmented_witness.get("history_manifest_signed") is True
                and segmented_witness.get("history_manifest_signature_key_id")
                and segmented_witness.get("history_manifest_sig_sha256")
                and segmented_witness.get("history_segment_count") == 1
                and segmented_witness.get("history_sealed_count") == 1
                and segmented_witness.get("history_active_count") == 1
                and segmented_witness.get("history_rotated_segments") == [1],
                "采集摘要包含分段历史计数与新封存段索引",
            )
            manifest_name = "witness_history_manifest.json"
            manifest_sig_name = "witness_history_manifest.sig"
            segment_name = "witness_history_segments/segment_00000001.jsonl"
            primary_manifest = archive_primary / manifest_name
            mirror_manifest = archive_mirror / manifest_name
            primary_manifest_sig = archive_primary / manifest_sig_name
            mirror_manifest_sig = archive_mirror / manifest_sig_name
            primary_segment = archive_primary / segment_name
            mirror_segment = archive_mirror / segment_name
            manifest_doc = json.loads(primary_manifest.read_text(encoding="utf-8"))
            assert_true(
                primary_manifest.read_bytes() == mirror_manifest.read_bytes()
                and primary_manifest_sig.read_bytes() == mirror_manifest_sig.read_bytes()
                and primary_segment.read_bytes() == mirror_segment.read_bytes()
                and primary_manifest.is_file()
                and primary_manifest_sig.is_file()
                and primary_segment.is_file()
                and len(primary_segment.read_text(encoding="utf-8").splitlines()) == 1
                and len(primary_history.read_text(encoding="utf-8").splitlines()) == 1
                and manifest_doc.get("segment_count") == 1
                and manifest_doc.get("sealed_count") == 1
                and manifest_doc.get("last_seq") == 1
                and manifest_doc["segments"][0].get("file")
                == "segment_00000001.jsonl",
                "双副本段文件与 manifest 字节一致且边界正确",
            )
            segmented_verify = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                    "--witness-anchor",
                    str(archive_anchor),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(segmented_verify.returncode == 0, "分段历史归档离线校验通过")
            segmented_report = json.loads(segmented_verify.stdout)
            assert_true(
                segmented_report.get("valid") is True
                and segmented_report.get("witness_history_count") == 2
                and segmented_report.get("witness_history_manifest_present") is True
                and segmented_report.get("witness_history_manifest_signed") is True
                and segmented_report.get("witness_history_manifest_signature_verified")
                is True
                and segmented_report.get("witness_history_segment_count") == 1
                and segmented_report.get("witness_history_sealed_count") == 1
                and segmented_report.get("witness_history_active_count") == 1
                and segmented_report.get("witness_history_segments_verified") is True
                and segmented_report.get("witness_history_verified") is True
                and segmented_report.get("witness_history_consistent") is True
                and segmented_report.get("witness_anchor_verified") is True
                and segmented_report.get("witness_anchor_signed") is True
                and segmented_report.get("witness_anchor_signature_verified") is True
                and segmented_report.get("witness_anchor_signature_key_ids")
                == [witness_key_id]
                and all(
                    item.get("witness_history_segment_count") == 1
                    and item.get("witness_history_segments_verified") is True
                    and item.get("witness_history_manifest_signature_verified") is True
                    and item.get("witness_anchor_signature_verified") is True
                    for item in segmented_report.get("archives", [])
                ),
                "离线校验报告包含段清单/段哈希/活动历史计数",
            )
            good_segment_bytes = primary_segment.read_bytes()
            primary_segment.write_bytes(good_segment_bytes + b" ")
            segmented_tampered = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                    "--witness-anchor",
                    str(archive_anchor),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(
                segmented_tampered.returncode == 1,
                "篡改见证历史段后离线校验失败",
            )
            segmented_tampered_report = json.loads(segmented_tampered.stdout)
            assert_true(
                segmented_tampered_report.get("valid") is False
                and segmented_tampered_report.get("witness_history_segments_verified")
                is False
                and any(
                    "witness history segment 1: sha256 mismatch" in item
                    for item in segmented_tampered_report.get("errors", [])
                ),
                "段文件哈希篡改被失败关闭检出",
            )
            primary_segment.write_bytes(good_segment_bytes)
            good_manifest_sig = primary_manifest_sig.read_bytes()
            primary_manifest_sig.unlink()
            mirror_manifest_sig.unlink()
            missing_manifest_sig = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "fetch_audit_checkpoint.py"),
                    "--verify-only",
                    "--out-dir",
                    str(archive_primary),
                    "--mirror-dir",
                    str(archive_mirror),
                    "--public-key",
                    str(public_file),
                    "--witness-public-key",
                    str(witness_public_file),
                    "--witness-anchor",
                    str(archive_anchor),
                ],
                cwd=ROOT,
                text=True,
                encoding="utf-8",
                errors="replace",
                capture_output=True,
                timeout=30,
            )
            assert_true(
                missing_manifest_sig.returncode == 1,
                "缺失 manifest 侧车签名后离线校验失败",
            )
            missing_manifest_sig_report = json.loads(missing_manifest_sig.stdout)
            assert_true(
                missing_manifest_sig_report.get("valid") is False
                and missing_manifest_sig_report.get(
                    "witness_history_manifest_signature_verified"
                )
                is False
                and any(
                    "witness_history_manifest.sig: witness history manifest signature missing"
                    in item
                    for item in missing_manifest_sig_report.get("errors", [])
                ),
                "manifest 侧车签名缺失被失败关闭检出",
            )
            primary_manifest_sig.write_bytes(good_manifest_sig)
            mirror_manifest_sig.write_bytes(good_manifest_sig)

        if not args.skip_mcp:
            print("\n[3/4] 构建 mcp 镜像")
            build(docker, "mcp", MCP_IMAGE)

            print("\n[4/4] 启动 MCP 容器")
            mcp_port = free_port()
            start_mcp(docker, mcp_port)
            mcp_base = f"http://127.0.0.1:{mcp_port}"
            mcp_ready = wait_http(f"{mcp_base}/readyz", timeout=60)
            assert_true(mcp_ready["status"] == "ready", "MCP /readyz status=ready")
            assert_true(mcp_ready["service_version"] == "0.32.0", "MCP 版本 0.32.0")
            mcp_health = wait_http(f"{mcp_base}/healthz", timeout=10)
            assert_true(
                mcp_health["status"] == "ok"
                and mcp_health["checks"] == {
                    "rules": "ok",
                    "audit": "ok",
                    "rate_limit": "ok",
                    "auth": "ok",
                },
                "MCP /healthz 规则、审计、限流与鉴权检查通过",
            )
            assert_true(
                mcp_health["rate_limit"]["backend"] == "sqlite"
                and mcp_health["rate_limit"]["healthy"] is True,
                "MCP /healthz SQLite 限流状态健康",
            )
            assert_true(
                mcp_health["auth"]["healthy"] is True
            and mcp_health["auth"]["active"] + mcp_health["auth"]["expired"]
            == mcp_health["auth"]["keys"],
                "MCP /healthz API Key 存储状态健康",
            )
        else:
            print("\n[3/4] 跳过 MCP")
            print("[4/4] 跳过 MCP")

        print("\nDocker 冒烟测试通过")
        return 0
    finally:
        cleanup(docker)
        shutil.rmtree(key_dir, ignore_errors=True)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (subprocess.CalledProcessError, AssertionError, RuntimeError) as exc:
        print(f"\n失败：{exc}", file=sys.stderr)
        sys.exit(1)
