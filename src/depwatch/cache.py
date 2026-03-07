"""File-based response cache for API calls."""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path


DEFAULT_CACHE_DIR = Path.home() / ".cache" / "depwatch"
DEFAULT_TTL_HOURS = 24


class Cache:
    """Simple file-based cache with TTL."""

    def __init__(self, cache_dir: Path = DEFAULT_CACHE_DIR, ttl_hours: float = DEFAULT_TTL_HOURS):
        self.cache_dir = cache_dir
        self.ttl_seconds = ttl_hours * 3600

    def _key_path(self, namespace: str, key: str) -> Path:
        safe_key = hashlib.sha256(key.encode()).hexdigest()[:32]
        return self.cache_dir / namespace / f"{safe_key}.json"

    def get(self, namespace: str, key: str) -> dict | list | None:
        path = self._key_path(namespace, key)
        if not path.exists():
            return None
        if (time.time() - path.stat().st_mtime) > self.ttl_seconds:
            path.unlink(missing_ok=True)
            return None
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None

    def set(self, namespace: str, key: str, data: dict | list) -> None:
        path = self._key_path(namespace, key)
        path.parent.mkdir(parents=True, exist_ok=True)
        # Atomic write: write to temp file then rename
        fd, tmp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
        try:
            os.write(fd, json.dumps(data).encode())
            os.close(fd)
            os.replace(tmp, path)
        except BaseException:
            os.close(fd) if not os.get_inheritable(fd) else None
            Path(tmp).unlink(missing_ok=True)
            raise

    def clear(self) -> None:
        import shutil

        if self.cache_dir.exists() and "depwatch" in self.cache_dir.parts:
            shutil.rmtree(self.cache_dir)
