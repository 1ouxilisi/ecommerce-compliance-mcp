#!/usr/bin/env python3
"""生产 HTTP 负载测试：纯标准库，支持认证、并发、p95/p99 与阈值退出码。"""

from __future__ import annotations

import argparse
import http.client
import json
import math
import os
import socket
import ssl
import sys
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

SAMPLE_TEXTS = (
    "这款面霜七天根治皱纹，全网最低价，央视推荐",
    "天然翡翠A货吊坠，配鉴定证书，支持复检",
    "这款杯子容量 500 毫升，食品级不锈钢材质",
    "直播间点赞抽奖，评论区扣 1 领福利，加微信私下转账",
)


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


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, math.ceil(pct / 100.0 * len(ordered)) - 1))
    return ordered[index]


def _worker(
    worker_id: int,
    count: int,
    url: str,
    api_key: str | None,
    timeout: float,
    insecure: bool,
    connect_ip: str | None,
    results: list[dict[str, Any]],
    lock: threading.Lock,
) -> None:
    parsed = urlsplit(url)
    host = parsed.hostname or "127.0.0.1"
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query

    def new_connection() -> http.client.HTTPConnection:
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            if insecure:
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
            return _ResolveHTTPSConnection(
                host,
                port,
                connect_ip=connect_ip,
                timeout=timeout,
                context=context,
            )
        return _ResolveHTTPConnection(
            host, port, connect_ip=connect_ip, timeout=timeout
        )

    headers = {"Content-Type": "application/json", "Connection": "keep-alive"}
    if api_key:
        headers["X-API-Key"] = api_key
    connection = new_connection()
    local_latencies: list[float] = []
    local_statuses: Counter[int] = Counter()
    local_errors: list[str] = []
    local_successes = 0

    for index in range(count):
        payload = json.dumps(
            {"text": SAMPLE_TEXTS[(worker_id + index) % len(SAMPLE_TEXTS)]},
            ensure_ascii=False,
        ).encode("utf-8")
        started = time.perf_counter()
        try:
            connection.request("POST", path, body=payload, headers=headers)
            response = connection.getresponse()
            raw = response.read()
            duration_ms = (time.perf_counter() - started) * 1000.0
            local_latencies.append(duration_ms)
            local_statuses[response.status] += 1
            ok = response.status == 200
            if ok:
                try:
                    body = json.loads(raw.decode("utf-8"))
                    ok = body.get("code") == 0
                except Exception:
                    ok = False
            if ok:
                local_successes += 1
            else:
                local_errors.append(f"HTTP {response.status}")
                if response.status in (401, 403):
                    connection.close()
                    connection = new_connection()
        except Exception as exc:  # noqa: BLE001 - 记录压测错误并重连
            local_latencies.append((time.perf_counter() - started) * 1000.0)
            local_errors.append(type(exc).__name__)
            try:
                connection.close()
            except Exception:
                pass
            connection = new_connection()

    try:
        connection.close()
    except Exception:
        pass
    with lock:
        results.append(
            {
                "worker": worker_id,
                "requests": count,
                "successes": local_successes,
                "statuses": dict(local_statuses),
                "errors": local_errors,
                "latencies_ms": local_latencies,
            }
        )


def run_load_test(
    *,
    url: str,
    requests_total: int,
    concurrency: int,
    timeout: float,
    api_key: str | None,
    insecure: bool,
    connect_ip: str | None = None,
) -> dict[str, Any]:
    workers = max(1, min(concurrency, requests_total))
    base = requests_total // workers
    remainder = requests_total % workers
    results: list[dict[str, Any]] = []
    lock = threading.Lock()
    threads: list[threading.Thread] = []
    started = time.perf_counter()
    for worker_id in range(workers):
        count = base + (1 if worker_id < remainder else 0)
        thread = threading.Thread(
            target=_worker,
            args=(worker_id, count, url, api_key, timeout, insecure, connect_ip, results, lock),
            daemon=True,
        )
        threads.append(thread)
        thread.start()
    for thread in threads:
        thread.join()
    elapsed = max(1e-9, time.perf_counter() - started)

    latencies: list[float] = []
    statuses: Counter[int] = Counter()
    failures = 0
    for result in results:
        latencies.extend(result["latencies_ms"])
        statuses.update(result["statuses"])
        failures += result["requests"] - result["successes"]
    total = sum(result["requests"] for result in results)
    success = total - failures
    return {
        "url": url,
        "requests": total,
        "concurrency": workers,
        "duration_seconds": round(elapsed, 4),
        "requests_per_second": round(total / elapsed, 2),
        "success": success,
        "failures": failures,
        "error_rate": round(failures / total, 6) if total else 1.0,
        "status_counts": {str(key): value for key, value in sorted(statuses.items())},
        "latency_ms": {
            "p50": round(percentile(latencies, 50), 3),
            "p95": round(percentile(latencies, 95), 3),
            "p99": round(percentile(latencies, 99), 3),
            "max": round(max(latencies), 3) if latencies else 0.0,
            "avg": round(sum(latencies) / len(latencies), 3) if latencies else 0.0,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="电商合规服务 HTTP 负载测试")
    parser.add_argument(
        "--url",
        default="http://127.0.0.1:8000/api/v1/ecommerce/compliance/check",
        help="检测接口完整 URL",
    )
    parser.add_argument("--concurrency", type=int, default=10)
    parser.add_argument("--requests", type=int, default=100)
    parser.add_argument("--timeout", type=float, default=5.0)
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--api-key-env", default="API_KEY")
    parser.add_argument("--connect-ip", default=None, help="将目标域名直连到指定 IP（本地自签/自定义域名测试用）")
    parser.add_argument("--insecure", action="store_true", help="HTTPS 压测时跳过证书校验")
    parser.add_argument("--max-error-rate", type=float, default=0.01)
    parser.add_argument("--max-p95-ms", type=float, default=500.0)
    parser.add_argument("--json-out", default=None)
    args = parser.parse_args(argv)

    if args.requests < 1 or args.concurrency < 1:
        parser.error("--requests and --concurrency must be >= 1")
    if args.timeout <= 0:
        parser.error("--timeout must be > 0")

    api_key = args.api_key or os.getenv(args.api_key_env, "") or None
    summary = run_load_test(
        url=args.url,
        requests_total=args.requests,
        concurrency=args.concurrency,
        timeout=args.timeout,
        api_key=api_key,
        insecure=args.insecure,
        connect_ip=args.connect_ip or None,
    )
    passed = (
        summary["error_rate"] <= args.max_error_rate
        and summary["latency_ms"]["p95"] <= args.max_p95_ms
    )
    summary["thresholds"] = {
        "max_error_rate": args.max_error_rate,
        "max_p95_ms": args.max_p95_ms,
    }
    summary["passed"] = passed
    output = json.dumps(summary, ensure_ascii=False, indent=2)
    if args.json_out:
        Path(args.json_out).write_text(output + "\n", encoding="utf-8")
    print(output)
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())