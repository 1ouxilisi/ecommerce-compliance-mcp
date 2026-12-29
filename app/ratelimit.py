"""进程内滑动窗口限流（单实例；多实例部署需在网关层统一限流）。"""

from __future__ import annotations

import math
import time
from collections import deque


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}

    def hit(self, key: str) -> tuple[bool, int]:
        """记录一次请求，返回 (是否放行, 建议重试秒数)。limit <= 0 表示不限流。"""
        if self.limit <= 0:
            return True, 0

        now = time.monotonic()
        queue = self._hits.setdefault(key, deque())
        while queue and now - queue[0] >= self.window_seconds:
            queue.popleft()

        if len(queue) >= self.limit:
            retry_after = max(1, math.ceil(self.window_seconds - (now - queue[0])))
            return False, retry_after

        queue.append(now)
        if len(self._hits) > 5000:
            self._prune(now)
        return True, 0

    def _prune(self, now: float) -> None:
        stale = [key for key, queue in self._hits.items() if not queue or now - queue[-1] >= self.window_seconds]
        for key in stale:
            self._hits.pop(key, None)


class RateLimiterPool:
    """按配额档位复用 SlidingWindowLimiter，支持租户级 rate_limit 覆盖。"""

    def __init__(self, default_limit: int) -> None:
        self.default_limit = default_limit
        self._limiters: dict[int, SlidingWindowLimiter] = {}

    def hit(self, key: str, limit_override: int | None = None) -> tuple[bool, int]:
        effective = self.default_limit if limit_override is None else limit_override
        if effective <= 0:
            return True, 0
        limiter = self._limiters.get(effective)
        if limiter is None:
            limiter = SlidingWindowLimiter(effective)
            self._limiters[effective] = limiter
        return limiter.hit(key)
