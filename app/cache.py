"""Redis state/rate-limit/cache layer with tenant namespacing and in-memory fallback."""
from __future__ import annotations

import json
import logging
import threading
import time
from typing import Any

from app import config, logging_utils

_logger = logging_utils.get_logger("aegisai.cache")


class _InMemoryStore:
    def __init__(self):
        self._lock = threading.Lock()
        self._kv: dict[str, tuple[str, float | None]] = {}
        self._counters: dict[str, tuple[int, float]] = {}

    def _prune_kv(self, key: str, now: float) -> str | None:
        item = self._kv.get(key)
        if not item:
            return None
        val, exp = item
        if exp is not None and now >= exp:
            self._kv.pop(key, None)
            return None
        return val

    def get(self, key: str) -> str | None:
        with self._lock:
            return self._prune_kv(key, time.time())

    def set(self, key: str, value: str, ttl_sec: int | None = None) -> None:
        exp = time.time() + ttl_sec if ttl_sec and ttl_sec > 0 else None
        with self._lock:
            self._kv[key] = (value, exp)

    def delete(self, key: str) -> None:
        with self._lock:
            self._kv.pop(key, None)
            self._counters.pop(key, None)

    def incr_window(self, key: str, window_sec: int) -> int:
        now = time.time()
        with self._lock:
            cnt, exp = self._counters.get(key, (0, 0.0))
            if now >= exp:
                cnt = 0
                exp = now + window_sec
            cnt += 1
            self._counters[key] = (cnt, exp)
            return cnt

    def get_window(self, key: str) -> int:
        now = time.time()
        with self._lock:
            cnt, exp = self._counters.get(key, (0, 0.0))
            if now >= exp:
                self._counters.pop(key, None)
                return 0
            return cnt

    def clear(self) -> None:
        with self._lock:
            self._kv.clear()
            self._counters.clear()


class CacheBackend:
    def __init__(self):
        self._mem = _InMemoryStore()
        self._lock = threading.Lock()
        self._client = None
        self._client_url: str | None = None

    def _redis(self):
        url = (config.REDIS_URL or "").strip()
        if not url:
            return None
        with self._lock:
            if self._client is None or self._client_url != url:
                import redis

                self._client = redis.Redis.from_url(
                    url,
                    decode_responses=True,
                    socket_connect_timeout=1.5,
                    socket_timeout=1.5,
                )
                self._client_url = url
            return self._client

    @staticmethod
    def ns(org_id: int, key: str) -> str:
        return f"aegis:t:{int(org_id)}:{key}"

    def is_redis_enabled(self) -> bool:
        return bool((config.REDIS_URL or "").strip())

    def get_json(self, org_id: int, key: str) -> Any | None:
        full = self.ns(org_id, key)
        client = self._redis()
        if client is not None:
            try:
                raw = client.get(full)
                return json.loads(raw) if raw is not None else None
            except Exception as exc:
                logging_utils.log_event(_logger, logging.WARNING, "redis get fallback", error=type(exc).__name__)
        raw = self._mem.get(full)
        return json.loads(raw) if raw is not None else None

    def set_json(self, org_id: int, key: str, value: Any, ttl_sec: int = 60) -> None:
        full = self.ns(org_id, key)
        raw = json.dumps(value, default=str)
        client = self._redis()
        if client is not None:
            try:
                if ttl_sec and ttl_sec > 0:
                    client.setex(full, ttl_sec, raw)
                else:
                    client.set(full, raw)
                return
            except Exception as exc:
                logging_utils.log_event(_logger, logging.WARNING, "redis set fallback", error=type(exc).__name__)
        self._mem.set(full, raw, ttl_sec)

    def delete(self, org_id: int, key: str) -> None:
        full = self.ns(org_id, key)
        client = self._redis()
        if client is not None:
            try:
                client.delete(full)
            except Exception as exc:
                logging_utils.log_event(_logger, logging.WARNING, "redis delete fallback", error=type(exc).__name__)
        self._mem.delete(full)

    def incr_rate_limit(self, org_id: int, client_id: str, window_sec: int = 60) -> int:
        bucket = int(time.time() // window_sec)
        full = self.ns(org_id, f"rl:{client_id}:{bucket}")
        client = self._redis()
        if client is not None:
            try:
                pipe = client.pipeline()
                pipe.incr(full)
                pipe.expire(full, window_sec + 5)
                res = pipe.execute()
                return int(res[0])
            except Exception as exc:
                logging_utils.log_event(_logger, logging.WARNING, "redis incr fallback", error=type(exc).__name__)
        return self._mem.incr_window(full, window_sec)

    def get_rate_count(self, org_id: int, client_id: str, window_sec: int = 60) -> int:
        bucket = int(time.time() // window_sec)
        full = self.ns(org_id, f"rl:{client_id}:{bucket}")
        client = self._redis()
        if client is not None:
            try:
                val = client.get(full)
                return int(val) if val is not None else 0
            except Exception as exc:
                logging_utils.log_event(_logger, logging.WARNING, "redis rate get fallback", error=type(exc).__name__)
        return self._mem.get_window(full)

    def ping(self) -> dict[str, Any]:
        if not self.is_redis_enabled():
            return {"enabled": False, "status": "disabled", "backend": "memory"}
        client = self._redis()
        try:
            ok = bool(client and client.ping())
            return {"enabled": True, "status": "ok" if ok else "error", "backend": "redis"}
        except Exception as exc:
            return {"enabled": True, "status": "error", "backend": "redis", "detail": type(exc).__name__}

    def reset(self) -> None:
        self._mem.clear()


cache = CacheBackend()
