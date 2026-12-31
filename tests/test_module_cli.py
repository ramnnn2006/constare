"""Run the package entry point in a fresh Python process."""

import subprocess
import sys
from pathlib import Path

from constare.version import __version__


def run_module(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "constare", *args],
        cwd=Path(__file__).resolve().parents[1],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )


def test_module_version() -> None:
    result = run_module("--version")
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == f"constare {__version__}"


def test_module_usage_error() -> None:
    result = run_module("--no-such-option")
    assert result.returncode == 3, result.stderr
    assert "--no-such-option" in result.stderr
