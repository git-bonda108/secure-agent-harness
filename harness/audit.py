"""Append-only structured audit log: one JSON object per event."""
from __future__ import annotations

import hashlib
import json
from collections import deque
from datetime import datetime, timezone
from typing import IO


def args_digest(args: object) -> str:
    """Arguments may hold confidential data, so the log keeps a digest, not the values."""
    return hashlib.sha256(json.dumps(args, sort_keys=True, default=repr).encode()).hexdigest()[:16]


class AuditLog:
    def __init__(self, stream: IO[str] | None = None, keep: int = 10_000):
        self.events: deque[dict] = deque(maxlen=keep)
        self._stream = stream

    def record(self, **event) -> None:
        event = {"ts": datetime.now(timezone.utc).isoformat(), **event}
        if self._stream is not None:
            self._stream.write(json.dumps(event) + "\n")
            self._stream.flush()
        self.events.append(event)
