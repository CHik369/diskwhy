import argparse
import importlib.util

from diskwhy.cli import build_parser


def test_cli_exposes_no_subparsers() -> None:
    parser = build_parser()
    subparsers = [
        action for action in parser._actions if isinstance(action, argparse._SubParsersAction)
    ]

    assert subparsers == []


def test_help_only_exposes_the_simple_entry_point() -> None:
    help_text = build_parser().format_help()

    assert "--deep" in help_text
    for advanced_option in (
        "--json",
        "--min-size",
        "--explain",
        "--project",
        "--no-projects",
        "--all",
        "--logical",
        "--workers",
        "--rules",
    ):
        assert advanced_option not in help_text


def test_package_contains_no_cleaner_module() -> None:
    assert importlib.util.find_spec("diskwhy.cleaner") is None
