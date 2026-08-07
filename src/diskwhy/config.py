from __future__ import annotations

import tomllib
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = Path.home() / ".config" / "diskwhy" / "config.toml"

DEFAULTS: dict[str, Any] = {
    "display": {
        "min_size": "10MB",
    },
}


def load_config(path: Path | None = None) -> dict[str, Any]:
    config_path = path or DEFAULT_CONFIG_PATH
    if not config_path.is_file():
        return DEFAULTS.copy()
    with open(config_path, "rb") as f:
        user = tomllib.load(f)
    merged = DEFAULTS.copy()
    for section, values in user.items():
        if section in merged and isinstance(merged[section], dict) and isinstance(values, dict):
            merged[section] = {**merged[section], **values}
        else:
            merged[section] = values
    return merged
