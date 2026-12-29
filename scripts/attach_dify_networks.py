# -*- coding: utf-8 -*-
r"""把默认 compose 的 mcp / api 容器接到 Dify 所在网络（重建容器后执行一次）。

背景：Dify 的「电商合规 MCP」工具走 http://ecommerce-compliance-mcp-mcp-1:8001/mcp，
请求经 Dify 的 ssrf_proxy(squid) 转发，因此 mcp 容器必须同时挂在这两个网络上：
  - docker-1161_default          （Dify 主网络，容器名解析）
  - docker-1161_ssrf_proxy_network（squid 所在网络，squid 才能解析容器名）
docker compose up -d 重建容器后手工 connect 的网络会丢失，Dify 会报
"Server error '503 Service Unavailable' for url 'http://ecommerce-compliance-mcp-mcp-1:8001/mcp'",
执行本脚本即可恢复（已接上的网络会自动跳过，可重复运行）。

用法：
    python scripts\attach_dify_networks.py
    python scripts\attach_dify_networks.py --containers ecommerce-compliance-mcp-mcp-1
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys

DEFAULT_CONTAINERS = [
    "ecommerce-compliance-mcp-mcp-1",
    "ecommerce-compliance-mcp-api-1",
]
DEFAULT_NETWORKS = [
    "docker-1161_default",
    "docker-1161_ssrf_proxy_network",
]


def run(cmd: list[str]) -> tuple[int, str, str]:
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--containers", nargs="*", default=DEFAULT_CONTAINERS)
    ap.add_argument("--networks", nargs="*", default=DEFAULT_NETWORKS)
    args = ap.parse_args()

    ok = True
    for name in args.containers:
        code, out, err = run(["docker", "inspect", "--format", "{{json .NetworkSettings.Networks}}", name])
        if code != 0:
            print(f"[skip] 容器不存在或未运行: {name} {err[:120]}")
            ok = False
            continue
        attached = set(json.loads(out or "{}").keys())
        for net in args.networks:
            if net in attached:
                print(f"[ok]   {name} 已在 {net}")
                continue
            c2, o2, e2 = run(["docker", "network", "connect", net, name])
            if c2 == 0:
                print(f"[add]  {name} -> {net}")
            else:
                print(f"[fail] {name} -> {net}: {e2[:160]}")
                ok = False
    print("done" if ok else "done with warnings")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())