from __future__ import annotations

from dataclasses import asdict, dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any


class Risk(StrEnum):
    SAFE = "SAFE"
    REVIEW = "REVIEW"
    PROTECTED = "PROTECTED"


class Recommendation(StrEnum):
    REVIEW = "review"
    VENDOR = "vendor"
    KEEP = "keep"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    path: str
    risk: Risk
    recommendation: Recommendation
    description: str
    reason: str
    regenerates: bool = False
    prevention: str | None = None
    manual_action: str | None = None
    cleanup_note: str | None = None
    owner_apps: tuple[str, ...] = ()
    process_names: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> Rule:
        return cls(
            id=value["id"],
            name=value["name"],
            category=value["category"],
            path=value["path"],
            risk=Risk(value["risk"]),
            recommendation=Recommendation(value["recommendation"]),
            description=value["description"],
            reason=value["reason"],
            regenerates=bool(value.get("regenerates", False)),
            prevention=value.get("prevention"),
            manual_action=value.get("manual_action"),
            cleanup_note=value.get("cleanup_note"),
            owner_apps=tuple(value.get("owner_apps", ())),
            process_names=tuple(value.get("process_names", ())),
        )


@dataclass(frozen=True)
class ScanStats:
    bytes_used: int
    files: int
    directories: int
    inaccessible: int


@dataclass(frozen=True)
class ScanResult:
    rule: Rule
    path: Path
    exists: bool
    stats: ScanStats
    owner_present: bool | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["path"] = str(self.path)
        data["rule"]["risk"] = self.rule.risk.value
        data["rule"]["recommendation"] = self.rule.recommendation.value
        return data


@dataclass(frozen=True)
class ProjectArtifact:
    kind: str
    path: Path
    risk: Risk
    stats: ScanStats
    rebuild_hint: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "path": str(self.path),
            "risk": self.risk.value,
            "stats": asdict(self.stats),
            "rebuild_hint": self.rebuild_hint,
        }
