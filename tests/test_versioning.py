"""Unit tests for normalized version parsing and range comparison (`aegisscan.versioning`)."""

from __future__ import annotations

import pytest

from aegisscan.versioning import compare_versions, is_version_affected, parse_version_key


@pytest.mark.parametrize(
    ("v_low", "v_high"),
    [
        ("1.0.0", "1.0.1"),
        ("2.4.9", "2.4.49"),
        ("9.7", "9.7p1"),
        ("9.7p1", "9.7p2"),
        ("9.7p1", "9.8"),
        ("9.7p9", "9.8p1"),
        ("1.1.1a", "1.1.1k"),
        ("1.1.1k", "1.1.1w"),
        ("1.3.5", "1.3.5a"),
        ("2.0.0-alpha.1", "2.0.0-beta.1"),
        ("2.0.0-beta.1", "2.0.0rc1"),
        ("2.0.0rc1", "2.0.0"),
    ],
)
def test_version_strict_ordering(v_low: str, v_high: str) -> None:
    assert compare_versions(v_low, v_high) == -1
    assert compare_versions(v_high, v_low) == 1
    assert compare_versions(v_low, v_low) == 0


def test_openssh_regresshion_range_catches_9_7p1_and_spares_9_8p1() -> None:
    assert not is_version_affected("8.4p1", "8.5", "9.8")
    assert is_version_affected("8.5p1", "8.5", "9.8")
    assert is_version_affected("9.7", "8.5", "9.8")
    assert is_version_affected("9.7p1", "8.5", "9.8")
    assert not is_version_affected("9.8", "8.5", "9.8")
    assert not is_version_affected("9.8p1", "8.5", "9.8")


def test_distro_metadata_stripped_cleanly() -> None:
    assert compare_versions("8.2p1-4ubuntu0.5", "8.2p1") == 0
    assert compare_versions("1.18.0+deb11u2", "1.18.0") == 0


def test_invalid_or_empty_versions_handled_safely() -> None:
    assert parse_version_key("") is None
    assert parse_version_key("unknown-banner") is None
    assert compare_versions("invalid", "1.0.0") == 0
    assert not is_version_affected("invalid", "1.0", "2.0")
