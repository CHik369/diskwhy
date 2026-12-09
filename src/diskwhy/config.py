from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "diskwhy" / "config.toml"

DEFAULTS: dict[str, Any] = {
    "display": {
        "min_size": "10MB",
    },
    "whitelist": {
        "ids": [],
        "paths": [],
    },
}


def load_config(path: Path | None = None) -> dict[str, Any]:
    config_path = path or DEFAULT_CONFIG_PATH
    if not config_path.is_file():
        return {k: dict(v) if isinstance(v, dict) else v for k, v in DEFAULTS.items()}
    with open(config_path, "rb") as f:
        user = tomllib.load(f)
    merged = {k: dict(v) if isinstance(v, dict) else v for k, v in DEFAULTS.items()}
    for section, values in user.items():
        if section in merged and isinstance(merged[section], dict) and isinstance(values, dict):
            merged[section] = {**merged[section], **values}
        else:
            merged[section] = values
    return merged


def is_whitelisted(
    *,
    target_id: str | None = None,
    path: Path | None = None,
    config: dict[str, Any] | None = None,
    home: Path | None = None,
) -> bool:
    """Return True if target_id or path is protected by [whitelist] in config.toml."""
    cfg = config or {}
    wl = cfg.get("whitelist", {})
    if not isinstance(wl, dict):
        return False

    ids = {str(item).strip().lower() for item in wl.get("ids", []) if str(item).strip()}
    if target_id and target_id.lower() in ids:
        return True

    if path is not None:
        scan_home = (home or Path.home()).resolve()
        try:
            resolved = path.resolve()
        except OSError:
            resolved = path
        for raw_prefix in wl.get("paths", []):
            raw_str = str(raw_prefix).strip()
            if not raw_str:
                continue
            prefix = (
                (scan_home / raw_str.removeprefix("~/")).resolve()
                if raw_str.startswith("~/")
                else Path(raw_str).expanduser().resolve()
            )
            if resolved == prefix or resolved.is_relative_to(prefix):
                return True
    return False
