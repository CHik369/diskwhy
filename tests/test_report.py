import pytest

from diskwhy.report import human_size, parse_size


@pytest.mark.parametrize(
    ("value", "expected"),
    [("500MB", 500 * 1024**2), ("1.5 GiB", int(1.5 * 1024**3)), ("42", 42)],
)
def test_parse_size(value: str, expected: int) -> None:
    assert parse_size(value) == expected


def test_human_size() -> None:
    assert human_size(3 * 1024**3) == "3.0 GiB"


def test_invalid_size() -> None:
    with pytest.raises(ValueError):
        parse_size("many")
