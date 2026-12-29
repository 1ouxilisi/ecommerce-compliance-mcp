"""轻量进程内指标，避免为单实例服务引入额外依赖。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

DURATION_BUCKETS: tuple[float, ...] = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)


@dataclass
class Metrics:
    started_at: float = field(default_factory=time.monotonic)
    requests_total: int = 0
    errors_total: int = 0
    checks_total: int = 0
    requests_in_flight: int = 0
    duration_count: int = 0
    duration_sum: float = 0.0
    duration_buckets: list[int] = field(
        default_factory=lambda: [0 for _ in DURATION_BUCKETS]
    )
    status_counts: dict[int, int] = field(default_factory=dict)
    rate_limit_rejections_total: int = 0
    rate_limit_store_errors_total: int = 0
    auth_store_errors_total: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def begin_request(self, *, is_check: bool = False) -> None:
        with self._lock:
            self.requests_total += 1
            self.requests_in_flight += 1
            if is_check:
                self.checks_total += 1

    def end_request(self, duration_seconds: float, status_code: int) -> None:
        duration = max(0.0, float(duration_seconds))
        with self._lock:
            self.requests_in_flight = max(0, self.requests_in_flight - 1)
            self.duration_count += 1
            self.duration_sum += duration
            for index, bound in enumerate(DURATION_BUCKETS):
                if duration <= bound:
                    self.duration_buckets[index] += 1
            status = int(status_code)
            self.status_counts[status] = self.status_counts.get(status, 0) + 1
            if status >= 500:
                self.errors_total += 1

    def record_request(self, *, is_check: bool = False) -> None:
        """兼容旧调用：记录请求开始。"""
        self.begin_request(is_check=is_check)

    def record_error(self) -> None:
        with self._lock:
            self.errors_total += 1

    def record_rate_limit_rejection(self) -> None:
        with self._lock:
            self.rate_limit_rejections_total += 1

    def record_rate_limit_store_error(self) -> None:
        with self._lock:
            self.rate_limit_store_errors_total += 1

    def record_auth_store_error(self) -> None:
        with self._lock:
            self.auth_store_errors_total += 1

    def snapshot(self) -> dict[str, object]:
        with self._lock:
            return {
                "requests_total": self.requests_total,
                "errors_total": self.errors_total,
                "checks_total": self.checks_total,
                "requests_in_flight": self.requests_in_flight,
                "duration_count": self.duration_count,
                "duration_sum": self.duration_sum,
                "duration_buckets": list(self.duration_buckets),
                "status_counts": dict(sorted(self.status_counts.items())),
                "rate_limit_rejections_total": self.rate_limit_rejections_total,
                "rate_limit_store_errors_total": self.rate_limit_store_errors_total,
                "auth_store_errors_total": self.auth_store_errors_total,
                "uptime_seconds": max(0.0, time.monotonic() - self.started_at),
            }
