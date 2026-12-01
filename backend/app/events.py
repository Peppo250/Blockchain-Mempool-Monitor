"""Thread-safe fan-out of JSON events to Server-Sent-Event subscribers.

Background threads (the mempool monitor) call `publish`; each SSE connection owns a bounded
asyncio.Queue on the server's event loop. Slow consumers drop their oldest events instead of
growing memory without bound.
"""
from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import deque
from typing import Any, Optional

QUEUE_SIZE = 500
HISTORY = 100


class Broadcaster:
    def __init__(self) -> None:
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._subs: set[asyncio.Queue] = set()
        self._lock = threading.Lock()
        self.history: deque = deque(maxlen=HISTORY)

    def bind_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    def subscribe(self) -> asyncio.Queue:
        q: asyncio.Queue = asyncio.Queue(maxsize=QUEUE_SIZE)
        with self._lock:
            self._subs.add(q)
        return q

    def unsubscribe(self, q: asyncio.Queue) -> None:
        with self._lock:
            self._subs.discard(q)

    @property
    def subscriber_count(self) -> int:
        return len(self._subs)

    def publish(self, event: str, data: Optional[dict[str, Any]] = None) -> None:
        msg = {"event": event, "ts": time.time(), "data": data or {}}
        self.history.append(msg)
        loop = self._loop
        if loop is None or loop.is_closed():
            return
        with self._lock:
            subs = list(self._subs)
        for q in subs:
            loop.call_soon_threadsafe(self._offer, q, msg)

    @staticmethod
    def _offer(q: asyncio.Queue, msg: dict) -> None:
        if q.full():
            try:
                q.get_nowait()
            except asyncio.QueueEmpty:
                pass
        q.put_nowait(msg)


def format_sse(msg: dict) -> str:
    return f"event: {msg['event']}\ndata: {json.dumps(msg, default=str)}\n\n"
