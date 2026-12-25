from pathlib import Path

import pytest

from stillopen.cli import main

ROOT = Path(__file__).parents[1]


def test_the_readme_shows_what_the_tool_prints(capsys: pytest.CaptureFixture[str]) -> None:
    command, shown = (ROOT / "README.md").read_text().split("$ stillopen ")[1].split("```")[0].split("\n", 1)
    file, *options = command.split()
    assert main([str(ROOT / file), *options]) == 1
    assert capsys.readouterr().out == shown
