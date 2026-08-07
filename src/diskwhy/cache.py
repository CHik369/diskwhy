from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

CACHE_DIR = Path.home() / ".cache" / "diskwhy"
CACHE_FILE = CACHE_DIR / "scan_cache.json"
CACHE_VERSION = 1


def _ensure_cache_dir() -> None:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)


def load_cache() -> dict[str, Any] | None:
    if not CACHE_FILE.is_file():
        return None
    try:
        with open(CACHE_FILE) as f:
            data = json.load(f)
        if data.get("version") != CACHE_VERSION:
            return None
        return data
    except (json.JSONDecodeError, OSError, KeyError):
        return None


def save_cache(
    apps: list[dict[str, Any]],
    scan_time: float,
) -> None:
    _ensure_cache_dir()
    payload = {
        "version": CACHE_VERSION,
        "scanned_at": time.time(),
        "scan_duration": scan_time,
        "apps": apps,
    }
    try:
        with open(CACHE_FILE, "w") as f:
            json.dump(payload, ensure_ascii=False, indent=2, fp=f)
    except OSError:
        pass


def is_cache_fresh(max_age_seconds: int = 3600) -> bool:
    cache = load_cache()
    if cache is None:
        return False
    scanned_at = cache.get("scanned_at", 0)
    return (time.time() - scanned_at) < max_age_seconds


def invalidate_cache() -> None:
    try:
        CACHE_FILE.unlink(missing_ok=True)
    except OSError:
        pass
