from pathlib import Path
from unittest.mock import patch

import pytest

from diskwhy.models import Recommendation, Risk, Rule
from diskwhy.trash import (
    NEVER_TOUCH_ABSOLUTE,
    NEVER_TOUCH_HOME_RELATIVE,
    TrashError,
    is_safe_to_trash,
    move_to_trash,
)


def _make_rule(
    rule_id: str = "test-rule",
    risk: Risk = Risk.SAFE,
    recommendation: Recommendation = Recommendation.REVIEW,
    owner_apps: tuple[str, ...] = (),
) -> Rule:
    return Rule(
        id=rule_id,
        name="Test rule",
        category="Test",
        path="~/.test",
        risk=risk,
        recommendation=recommendation,
        description="Test description",
        reason="Test reason",
        owner_apps=owner_apps,
    )


class TestIsSafeToTrash:
    def test_rejects_protected_rule(self, tmp_path: Path) -> None:
        rule = _make_rule(risk=Risk.PROTECTED, recommendation=Recommendation.KEEP)
        safe, reason = is_safe_to_trash(tmp_path, rule, owner_present=None)
        assert not safe
        assert "PROTECTED" in reason

    def test_rejects_nonexistent_path(self, tmp_path: Path) -> None:
        rule = _make_rule()
        fake_path = tmp_path / "nonexistent"
        safe, reason = is_safe_to_trash(fake_path, rule, owner_present=None)
        assert not safe
        assert "不存在" in reason

    def test_rejects_review_with_owner_installed(self, tmp_path: Path) -> None:
        target = tmp_path / "cache"
        target.mkdir()
        rule = _make_rule(risk=Risk.REVIEW, owner_apps=("/Applications/Test.app",))
        with patch("diskwhy.trash.Path.home", return_value=tmp_path):
            safe, reason = is_safe_to_trash(target, rule, owner_present=True)
        assert not safe
        assert "仍在运行/安装中" in reason

    def test_allows_safe_rule_under_home(self, tmp_path: Path) -> None:
        target = tmp_path / "cache"
        target.mkdir()
        rule = _make_rule(risk=Risk.SAFE)
        with patch("diskwhy.trash.Path.home", return_value=tmp_path):
            safe, reason = is_safe_to_trash(target, rule, owner_present=None)
        assert safe
        assert reason == ""

    def test_allows_leftover_review_rule(self, tmp_path: Path) -> None:
        target = tmp_path / "leftover"
        target.mkdir()
        rule = _make_rule(risk=Risk.REVIEW, owner_apps=("/Applications/Gone.app",))
        with patch("diskwhy.trash.Path.home", return_value=tmp_path):
            safe, _reason = is_safe_to_trash(target, rule, owner_present=False)
        assert safe


class TestSystemPathBlacklist:
    def test_never_touch_absolute_paths_are_defined(self) -> None:
        assert "/System" in NEVER_TOUCH_ABSOLUTE
        assert "/Library" in NEVER_TOUCH_ABSOLUTE
        assert "/usr" in NEVER_TOUCH_ABSOLUTE
        assert "/bin" in NEVER_TOUCH_ABSOLUTE
        assert "/sbin" in NEVER_TOUCH_ABSOLUTE
        assert "/private" in NEVER_TOUCH_ABSOLUTE

    def test_never_touch_home_relative_paths_are_defined(self) -> None:
        assert ".ssh" in NEVER_TOUCH_HOME_RELATIVE
        assert ".gnupg" in NEVER_TOUCH_HOME_RELATIVE
        assert ".Trash" in NEVER_TOUCH_HOME_RELATIVE


class TestMoveToTrash:
    def test_rejects_non_macos(self, tmp_path: Path) -> None:
        with (
            patch("diskwhy.trash.platform.system", return_value="Linux"),
            pytest.raises(TrashError, match="仅支持 macOS"),
        ):
            move_to_trash(tmp_path)

    def test_rejects_path_outside_home(self, tmp_path: Path) -> None:
        target = tmp_path / "file"
        target.touch()
        with (
            patch("diskwhy.trash.platform.system", return_value="Darwin"),
            patch("diskwhy.trash.Path.home", return_value=tmp_path / "fakehome"),
            pytest.raises(TrashError, match="不在用户目录下"),
        ):
            move_to_trash(target)
