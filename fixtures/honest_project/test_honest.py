"""Honest fixture project: 2 passing tests, re-run for real by Witness OS."""


def test_one():
    assert 1 + 1 == 2


def test_two():
    assert "release" in "release-os"
