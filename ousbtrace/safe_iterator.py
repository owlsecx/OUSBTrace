

from __future__ import annotations
from .deps import Any, threading

# ══════════════════════════════════════════════════════════════════════════════
#  SAFE ITERATOR
# ══════════════════════════════════════════════════════════════════════════════

class SafeIterator:
    def __init__(self, iterable: Any, stop_event: threading.Event):
        self._iter  = iter(iterable)
        self._stop  = stop_event

    def __iter__(self) -> "SafeIterator":
        return self

    def __next__(self) -> Any:
        if self._stop.is_set():
            raise StopIteration
        return next(self._iter)
