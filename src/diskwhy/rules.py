from __future__ import annotations

import json
import re
from importlib.resources import files
from pathlib import Path, PurePosixPath

from diskwhy.models import Recommendation, Risk, Rule


class RuleError(ValueError):
    pass


RULE_ID = re.compile(r"^[a-z0-9][a-z0-9-]*$")


def default_rules_path() -> Path:
    return Path(str(files("diskwhy.data").joinpath("rules.json")))


def load_rules(path: Path | None = None) -> list[Rule]:
    source = path or default_rules_path()
    try:
        raw = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        raise RuleError(f"Cannot load rules from {source}: {error}") from error

    if not isinstance(raw, dict) or not isinstance(raw.get("rules"), list):
        raise RuleError("Rules file must contain a top-level 'rules' array")

    result: list[Rule] = []
    seen: set[str] = set()
    for index, item in enumerate(raw["rules"]):
        if not isinstance(item, dict):
            raise RuleError(f"Invalid rule at index {index}: expected an object")
        owner_apps = item.get("owner_apps", [])
        if not isinstance(owner_apps, list) or not all(
            isinstance(path, str) for path in owner_apps
        ):
            raise RuleError(f"Invalid rule at index {index}: owner_apps must be an array of paths")
        process_names = item.get("process_names", [])
        if not isinstance(process_names, list) or not all(
            isinstance(name, str) and name.strip() for name in process_names
        ):
            raise RuleError(
                f"Invalid rule at index {index}: process_names must be an array of names"
            )
        try:
            rule = Rule.from_dict(item)
        except (KeyError, TypeError, ValueError) as error:
            raise RuleError(f"Invalid rule at index {index}: {error}") from error
        if rule.id in seen:
            raise RuleError(f"Duplicate rule id: {rule.id}")
        if not RULE_ID.fullmatch(rule.id):
            raise RuleError(
                f"Rule id must contain only lowercase letters, digits, and hyphens: {rule.id}"
            )
        if not rule.path.startswith("~/"):
            raise RuleError(f"Rule {rule.id} must use a home-relative path")
        if ".." in PurePosixPath(rule.path.removeprefix("~/")).parts:
            raise RuleError(f"Rule {rule.id} cannot traverse outside its declared path")
        for owner_path in rule.owner_apps:
            if not owner_path.startswith(("~/", "/")):
                raise RuleError(f"Rule {rule.id} has an invalid owner app path: {owner_path}")
            if ".." in PurePosixPath(owner_path.removeprefix("~/")).parts:
                raise RuleError(f"Rule {rule.id} has a traversing owner app path")
        if rule.risk is Risk.PROTECTED and rule.recommendation is not Recommendation.KEEP:
            raise RuleError(f"Protected rule {rule.id} must recommend keeping the data")
        seen.add(rule.id)
        result.append(rule)
    return result


def find_rules(rules: list[Rule], ids: list[str]) -> list[Rule]:
    by_id = {rule.id: rule for rule in rules}
    missing = sorted(set(ids) - set(by_id))
    if missing:
        raise RuleError(f"Unknown rule id(s): {', '.join(missing)}")
    return [by_id[rule_id] for rule_id in ids]
