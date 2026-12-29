"""滑动窗口限流：默认进程内内存实现，可选 SQLite 共享持久实现。

- ``memory``：单进程内存计数，延迟最低，但重启归零且 API/MCP 进程各自独立计数。
- ``sqlite``：API 与 MCP 共用同一 SQLite 文件（WAL 模式 + BEGIN IMMEDIATE），
  跨进程原子计数，重启后窗口内计数保留；存储异常时抛出
  ``RateLimitStoreError``，由调用方失败关闭而不是放行。
"""

from __future__ import annotations

import logging
import math
import os
import sqlite3
import threading
import time
from collections import deque

logger = logging.getLogger("ecommerce_compliance.ratelimit")


class RateLimitStoreError(RuntimeError):
    """限流存储不可用；调用方应返回 503/失败关闭，而不是跳过限流。"""


class SlidingWindowLimiter:
    def __init__(self, limit: int, window_seconds: float = 60.0) -> None:
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, key: str) -> tuple[bool, int]:
        """记录一次请求，返回 (是否放行, 建议重试秒数)。limit <= 0 表示不限流。"""
        if self.limit <= 0:
            return True, 0

        with self._lock:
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

    backend = "memory"

    def __init__(self, default_limit: int) -> None:
        self.default_limit = default_limit
        self._limiters: dict[int, SlidingWindowLimiter] = {}
        self._lock = threading.Lock()

    def hit(self, key: str, limit_override: int | None = None) -> tuple[bool, int]:
        effective = self.default_limit if limit_override is None else limit_override
        if effective <= 0:
            return True, 0
        with self._lock:
            limiter = self._limiters.get(effective)
            if limiter is None:
                limiter = SlidingWindowLimiter(effective)
                self._limiters[effective] = limiter
        return limiter.hit(key)

    def health(self) -> dict[str, object]:
        return {"backend": self.backend, "healthy": True, "store_errors": 0}

    def close(self) -> None:
        return None


class SqliteRateLimiterPool:
    """跨进程共享的 SQLite 滑动窗口限流器。

    每个 ``(key, effective_limit)`` 对应一个桶；请求在 ``BEGIN IMMEDIATE``
    事务内完成过期清理、计数判定与写入，多个进程（API/MCP）共享同一数据库时
    不会超发。``limit <= 0`` 时不触碰数据库直接放行。
    """

    backend = "sqlite"

    def __init__(
        self,
        default_limit: int,
        db_path: str,
        *,
        window_seconds: float = 60.0,
        busy_timeout_ms: int = 5000,
        clock=time.time,
    ) -> None:
        if not str(db_path or "").strip():
            raise RateLimitStoreError("RATE_LIMIT_DB_PATH is required for sqlite backend")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be greater than 0")
        if busy_timeout_ms <= 0:
            raise ValueError("busy_timeout_ms must be greater than 0")
        self.default_limit = default_limit
        self.db_path = str(db_path)
        self.window_seconds = float(window_seconds)
        self.busy_timeout_ms = int(busy_timeout_ms)
        self._clock = clock
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._closed = False
        self._store_errors = 0
        self._consecutive_errors = 0
        self._last_prune_monotonic = time.monotonic()

        try:
            conn = sqlite3.connect(
                self.db_path,
                timeout=self.busy_timeout_ms / 1000.0,
                isolation_level=None,
                check_same_thread=False,
            )
            conn.execute(f"PRAGMA busy_timeout = {self.busy_timeout_ms}")
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA temp_store = MEMORY")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS rate_limit_hits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    bucket TEXT NOT NULL,
                    hit_at REAL NOT NULL
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_limit_hits_bucket_time "
                "ON rate_limit_hits (bucket, hit_at)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_rate_limit_hits_time "
                "ON rate_limit_hits (hit_at)"
            )
            # 启动时清一次过期记录，避免进程重启后历史行长期残留。
            conn.execute(
                "DELETE FROM rate_limit_hits WHERE hit_at <= ?",
                (self._now() - self.window_seconds,),
            )
            self._conn = conn
        except (sqlite3.Error, OSError) as exc:
            raise RateLimitStoreError(
                f"failed to initialize sqlite rate limit store: {exc}"
            ) from exc

    def _now(self) -> float:
        return float(self._clock())

    def _rollback_quietly(self) -> None:
        if self._conn is None:
            return
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass

    def hit(self, key: str, limit_override: int | None = None) -> tuple[bool, int]:
        effective = self.default_limit if limit_override is None else limit_override
        if effective <= 0:
            return True, 0

        bucket = f"{key}\x1f{effective}"
        now = self._now()
        cutoff = now - self.window_seconds
        with self._lock:
            if self._closed or self._conn is None:
                raise RateLimitStoreError("rate limit store unavailable")
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "DELETE FROM rate_limit_hits WHERE bucket = ? AND hit_at <= ?",
                    (bucket, cutoff),
                )
                row = conn.execute(
                    "SELECT COUNT(*), MIN(hit_at) FROM rate_limit_hits WHERE bucket = ?",
                    (bucket,),
                ).fetchone()
                count = int(row[0] or 0)
                oldest = row[1]
                if count >= effective:
                    retry_after = 1
                    if oldest is not None:
                        retry_after = max(
                            1,
                            math.ceil(self.window_seconds - (now - float(oldest))),
                        )
                    conn.execute("COMMIT")
                    self._consecutive_errors = 0
                    return False, retry_after

                conn.execute(
                    "INSERT INTO rate_limit_hits (bucket, hit_at) VALUES (?, ?)",
                    (bucket, now),
                )
                monotonic_now = time.monotonic()
                if monotonic_now - self._last_prune_monotonic >= min(
                    self.window_seconds, 60.0
                ):
                    conn.execute(
                        "DELETE FROM rate_limit_hits WHERE hit_at <= ?",
                        (cutoff,),
                    )
                    self._last_prune_monotonic = monotonic_now
                conn.execute("COMMIT")
                self._consecutive_errors = 0
                return True, 0
            except sqlite3.Error as exc:
                self._rollback_quietly()
                self._store_errors += 1
                self._consecutive_errors += 1
                logger.error("sqlite rate limit store error: %s", exc)
                raise RateLimitStoreError("rate limit store unavailable") from exc

    def health(self) -> dict[str, object]:
        healthy = (
            not self._closed
            and self._conn is not None
            and self._consecutive_errors == 0
        )
        return {
            "backend": self.backend,
            "healthy": healthy,
            "store_errors": self._store_errors,
        }

    def close(self) -> None:
        with self._lock:
            self._closed = True
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None


def create_rate_limiter_pool(
    default_limit: int,
    *,
    backend: str | None = None,
    db_path: str | None = None,
    window_seconds: float = 60.0,
    busy_timeout_ms: int | None = None,
    clock=time.time,
) -> RateLimiterPool | SqliteRateLimiterPool:
    """按环境变量构造限流器池。

    ``RATE_LIMIT_BACKEND``：默认 ``memory``，可选 ``sqlite``；
    ``RATE_LIMIT_DB_PATH``：``sqlite`` 模式必填；
    ``RATE_LIMIT_BUSY_TIMEOUT_MS``：SQLite 锁等待毫秒数，默认 5000。
    """
    backend_name = (
        backend if backend is not None else os.getenv("RATE_LIMIT_BACKEND", "memory")
    )
    backend_name = (backend_name or "memory").strip().lower()
    if backend_name in ("memory", "mem", "inmemory"):
        return RateLimiterPool(default_limit)
    if backend_name in ("sqlite", "sqlite3"):
        path = (
            db_path
            if db_path is not None
            else os.getenv("RATE_LIMIT_DB_PATH", "")
        )
        path = (path or "").strip()
        if not path:
            raise RateLimitStoreError(
                "RATE_LIMIT_DB_PATH is required when RATE_LIMIT_BACKEND=sqlite"
            )
        timeout_ms = busy_timeout_ms
        if timeout_ms is None:
            raw_timeout = os.getenv("RATE_LIMIT_BUSY_TIMEOUT_MS", "5000").strip()
            try:
                timeout_ms = int(raw_timeout)
            except ValueError as exc:
                raise ValueError(
                    "RATE_LIMIT_BUSY_TIMEOUT_MS must be an integer"
                ) from exc
        return SqliteRateLimiterPool(
            default_limit,
            path,
            window_seconds=window_seconds,
            busy_timeout_ms=timeout_ms,
            clock=clock,
        )
    raise ValueError("RATE_LIMIT_BACKEND must be 'memory' or 'sqlite'")
