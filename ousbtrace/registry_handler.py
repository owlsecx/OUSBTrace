

from __future__ import annotations
from .deps import Any, List, REGISTRY_OK, Registry, RegistryKeyNotFoundException, os, threading, time, weakref

# ══════════════════════════════════════════════════════════════════════════════
#  TIMEOUT REGISTRY HANDLER
# ══════════════════════════════════════════════════════════════════════════════

class TimeoutRegistry:
    def __init__(self, timeout: float = 60.0):
        self.timeout    = timeout
        self._stop_flag = threading.Event()
        self._cache: weakref.WeakValueDictionary = weakref.WeakValueDictionary()

    def stop(self):
        self._stop_flag.set()

    def is_stopped(self) -> bool:
        return self._stop_flag.is_set()

    def open_hive(self, path: str) -> Any:
        if self._stop_flag.is_set():
            raise TimeoutError("Stopped by user")
        if not REGISTRY_OK:
            raise ImportError("python-registry not installed — pip install python-registry")
        path = os.path.abspath(path)
        cached = self._cache.get(path)
        if cached is not None:
            return cached
        t0 = time.perf_counter()
        try:
            log1 = path + ".LOG1"
            log2 = path + ".LOG2"
            tx: List[str] = []
            for log in (log1, log2):
                if os.path.exists(log) and os.path.getsize(log) > 0:
                    tx.append(log)
            reg = Registry.Registry(path, tx) if tx else Registry.Registry(path)
        except Exception as e:
            raise RuntimeError(f"Cannot open hive — corrupt/encrypted/wrong format: {e}")
        elapsed = time.perf_counter() - t0
        if elapsed > self.timeout:
            raise TimeoutError(f"Registry open timed out after {elapsed:.1f}s")
        if len(self._cache) > 8:
            self._cache.clear()
        self._cache[path] = reg
        return reg

    def safe_open_key(self, reg: Any, path: str, default: Any = None) -> Any:
        if self._stop_flag.is_set():
            raise TimeoutError("Stopped by user")
        try:
            return reg.open(path)
        except (RegistryKeyNotFoundException, Exception):
            return default

    def safe_values(self, key: Any) -> List[Any]:
        try:
            return list(key.values())
        except Exception:
            return []

    def safe_subkeys(self, key: Any) -> List[Any]:
        try:
            return list(key.subkeys())
        except Exception:
            return []
