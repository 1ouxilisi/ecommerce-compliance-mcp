#!/usr/bin/env python3
"""Docker 冒烟测试：构建 api/mcp 两个 target，起容器并验证关键接口。

用法（仓库根目录，需要 Docker daemon 已启动）：
    python scripts/docker_smoke.py
    python scripts/docker_smoke.py --skip-mcp
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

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
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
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


def build(docker: str, target: str, image: str) -> None:
    run(
        [
            docker,
            "build",
            "--target",
            target,
            "--build-arg",
            "APP_VERSION=0.4.1",
            "-t",
            image,
            ".",
        ]
    )


def start_api(docker: str, port: int) -> None:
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
            "-e",
            f"API_KEY={API_KEY}",
            "-e",
            "RATE_LIMIT_PER_MINUTE=0",
            API_IMAGE,
        ],
        capture=True,
    )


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
    try:
        print("\n[1/4] 构建 api 镜像")
        build(docker, "api", API_IMAGE)

        print("\n[2/4] 启动 REST 容器")
        start_api(docker, api_port)
        base = f"http://127.0.0.1:{api_port}"

        health = wait_http(f"{base}/healthz")
        assert_true(health["status"] == "ok", "healthz status=ok")
        assert_true(health["service_version"] == "0.4.1", "版本 0.4.1")
        assert_true(health["rule_version"] == "v1.6", "规则 v1.6")
        assert_true(health["groups"] == 24 and health["keywords"] == 371, "24 类 / 371 词")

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

        if not args.skip_mcp:
            print("\n[3/4] 构建 mcp 镜像")
            build(docker, "mcp", MCP_IMAGE)

            print("\n[4/4] 启动 MCP 容器")
            mcp_port = free_port()
            start_mcp(docker, mcp_port)
            wait_tcp("127.0.0.1", mcp_port, timeout=60)
            assert_true(True, f"MCP 端口 {mcp_port} 已监听")
        else:
            print("\n[3/4] 跳过 MCP")
            print("[4/4] 跳过 MCP")

        print("\nDocker 冒烟测试通过")
        return 0
    finally:
        cleanup(docker)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (subprocess.CalledProcessError, AssertionError, RuntimeError) as exc:
        print(f"\n失败：{exc}", file=sys.stderr)
        sys.exit(1)
