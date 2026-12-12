"""Library CLI argument handling (from test_ship_hardening.py, 2026-12-09 review; serve cases removed)."""

from __future__ import annotations

import pytest

from rubberbandbox import cli


def test_help_exits_zero_on_stdout(capsys):
    assert cli.main(["--help"]) == 0
    assert capsys.readouterr().out.strip()


@pytest.mark.parametrize("argv", [["demo", "--clerk", "typo"], ["demo", "--clerk"], ["demo", "--pace", "x"],
                                  ["clean", "--clerk"]])
def test_cli_rejects_bad_demo_and_clerk_arguments(argv):
    assert cli.main(argv) == 2
