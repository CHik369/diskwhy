import os
from pathlib import Path

from diskwhy.models import Recommendation, Risk, Rule
from diskwhy.scanner import (
    discover_project_artifacts,
    measure_path,
    owner_is_present,
    scan_rule,
)


def make_rule(path: str) -> Rule:
    return Rule(
        id="test-cache",
        name="Test cache",
        category="Test",
        path=path,
        risk=Risk.SAFE,
        recommendation=Recommendation.REVIEW,
        description="Test",
        reason="Test",
    )


def test_measure_path_deduplicates_hard_links_and_skips_symlinks(tmp_path: Path) -> None:
    data = tmp_path / "cache"
    data.mkdir()
    original = data / "payload.bin"
    original.write_bytes(b"x" * 128)
    os.link(original, data / "hard-link.bin")
    (data / "symbolic-link.bin").symlink_to(original)

    stats = measure_path(data, logical=True)

    assert stats.bytes_used == 128
    assert stats.files == 1
    assert stats.directories == 1
    assert stats.inaccessible == 0


def test_scan_rule_expands_current_home(tmp_path: Path) -> None:
    cache = tmp_path / ".cache" / "sample"
    cache.mkdir(parents=True)
    (cache / "file").write_bytes(b"abc")

    result = scan_rule(make_rule("~/.cache/sample"), tmp_path, logical=True)[0]

    assert result.path == cache
    assert result.stats.bytes_used == 3


def test_detects_missing_owner_app(tmp_path: Path) -> None:
    base = make_rule("~/.cache/sample")
    rule = Rule(
        id=base.id,
        name=base.name,
        category=base.category,
        path=base.path,
        risk=base.risk,
        recommendation=base.recommendation,
        description=base.description,
        reason=base.reason,
        owner_apps=("~/Applications/Missing.app",),
    )

    assert owner_is_present(rule, tmp_path) is False
    app = tmp_path / "Applications" / "Missing.app"
    app.mkdir(parents=True)
    assert owner_is_present(rule, tmp_path) is True


def test_detects_owner_app_from_glob(tmp_path: Path) -> None:
    base = make_rule("~/.cache/sample")
    rule = Rule(
        id=base.id,
        name=base.name,
        category=base.category,
        path=base.path,
        risk=base.risk,
        recommendation=base.recommendation,
        description=base.description,
        reason=base.reason,
        owner_apps=("~/Applications/Toolbox/*/PhpStorm.app",),
    )
    app = tmp_path / "Applications" / "Toolbox" / "2026.2" / "PhpStorm.app"
    app.mkdir(parents=True)

    assert owner_is_present(rule, tmp_path) is True


def test_discovers_artifacts_without_descending_into_them(tmp_path: Path) -> None:
    project = tmp_path / "project"
    modules = project / "node_modules"
    nested_fake = modules / "dependency" / ".next"
    next_build = project / ".next"
    nested_fake.mkdir(parents=True)
    next_build.mkdir(parents=True)
    (modules / "package.bin").write_bytes(b"a" * 10)
    (next_build / "build.bin").write_bytes(b"b" * 20)

    results = discover_project_artifacts(tmp_path, logical=True)

    assert {item.path for item in results} == {modules, next_build}
    assert sum(item.stats.bytes_used for item in results) == 30
