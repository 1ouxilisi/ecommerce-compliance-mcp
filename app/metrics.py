"""轻量进程内指标，避免为单实例服务引入额外依赖。"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field


@dataclass
class Metrics:
    started_at: float = field(default_factory=time.monotonic)
    requests_total: int = 0
    errors_total: int = 0
    checks_total: int = 0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def record_request(self, *, is_check: bool = False) -> None:
        with self._lock:
            self.requests_total += 1
            if is_check:
                self.checks_total += 1

    def record_error(self) -> None:
        with self._lock:
            self.errors_total += 1

    def snapshot(self) -> dict[str, float]:
        with self._lock:
            return {
                "requests_total": self.requests_total,
                "errors_total": self.errors_total,
                "checks_total": self.checks_total,
                "uptime_seconds": max(0.0, time.monotonic() - self.started_at),
            }
