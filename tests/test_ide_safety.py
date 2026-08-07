from diskwhy.models import Recommendation, Risk
from diskwhy.rules import load_rules


def test_ide_knowledge_base_only_advises_and_protects_user_data() -> None:
    rules = {rule.id: rule for rule in load_rules()}

    for rule_id in ("cursor-cache", "cursor-code-cache", "cursor-cached-data"):
        assert rules[rule_id].risk is Risk.REVIEW
        assert rules[rule_id].recommendation is Recommendation.REVIEW
        assert rules[rule_id].process_names == ("Cursor",)

    assert rules["cursor-user-data"].risk is Risk.PROTECTED
    assert rules["cursor-user-data"].recommendation is Recommendation.KEEP
    assert rules["phpstorm-caches"].recommendation is Recommendation.VENDOR
    assert rules["jetbrains-user-data"].risk is Risk.PROTECTED
    assert rules["phpstorm-preferences"].risk is Risk.PROTECTED
    assert rules["phpstorm-application-support"].recommendation is Recommendation.KEEP
