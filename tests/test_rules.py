from pathlib import Path

import pytest

from diskwhy.models import Recommendation, Risk
from diskwhy.rules import RuleError, load_rules


def test_bundled_rules_are_valid_and_portable() -> None:
    rules = load_rules()

    assert len(rules) >= 25
    assert len({rule.id for rule in rules}) == len(rules)
    assert all(rule.path.startswith("~/") for rule in rules)
    assert all("/Users/" not in rule.path for rule in rules)
    assert all(
        rule.recommendation is Recommendation.KEEP for rule in rules if rule.risk is Risk.PROTECTED
    )


def test_rejects_absolute_rule_path(tmp_path: Path) -> None:
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        """{
          "rules": [{
            "id": "bad", "name": "Bad", "category": "Test",
            "path": "/Users/someone/Documents", "risk": "SAFE",
            "recommendation": "review", "description": "bad", "reason": "bad"
          }]
        }""",
        encoding="utf-8",
    )

    with pytest.raises(RuleError, match="home-relative"):
        load_rules(rules_file)


def test_rejects_traversing_rule_id_and_path(tmp_path: Path) -> None:
    rules_file = tmp_path / "rules.json"
    rules_file.write_text(
        """{
          "rules": [{
            "id": "../../escape", "name": "Bad", "category": "Test",
            "path": "~/Library/Caches/../../Documents", "risk": "SAFE",
            "recommendation": "review", "description": "bad", "reason": "bad"
          }]
        }""",
        encoding="utf-8",
    )

    with pytest.raises(RuleError, match="Rule id"):
        load_rules(rules_file)
