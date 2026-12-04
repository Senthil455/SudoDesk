from __future__ import annotations

import asyncio
import time
from collections import defaultdict, deque

from app.core.errors import RateLimitError


class InMemoryRateLimiter:
    """Small fixed-window limiter for single-instance deployments.

    In multi-instance production deployments set REDIS-backed limits at the
    reverse proxy / add a shared store; the interface is intentionally simple.
    """

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = asyncio.Lock()

    async def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        async with self._lock:
            queue = self._events[key]
            cutoff = now - window_seconds
            while queue and queue[0] < cutoff:
                queue.popleft()
            if len(queue) >= limit:
                raise RateLimitError()
            queue.append(now)
            # Best-effort cleanup to avoid unbounded growth.
            if len(self._events) > 5000:
                stale = [k for k, q in self._events.items() if not q or q[-1] < cutoff]
                for k in stale[:1000]:
                    self._events.pop(k, None)

    async def reset(self, key: str) -> None:
        async with self._lock:
            self._events.pop(key, None)


rate_limiter = InMemoryRateLimiter()
