from __future__ import annotations

from pathlib import Path

import pytest

pytest_plugins = ["pytester"]

_CONFTEST = (Path(__file__).resolve().parent / "conftest.py").read_text(encoding="utf-8")


def test_agent_host_skips_when_claude_is_not_on_path(
    pytester: pytest.Pytester, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "")
    pytester.makeconftest(_CONFTEST)
    pytester.makepyfile(
        """
        def test_uses_agent_host(agent_host):
            assert agent_host.project.is_dir()
        """
    )

    result = pytester.runpytest("-q", "-rs")
    result.assert_outcomes(skipped=1)
    result.stdout.fnmatch_lines(["*the claude binary is not on PATH*"])


def test_agent_host_returns_host_when_claude_is_on_path(
    pytester: pytest.Pytester, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name in ("claude", "claude.exe"):
        fake = bin_dir / name
        fake.write_text("", encoding="utf-8")
        fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(bin_dir))

    pytester.makeconftest(_CONFTEST)
    pytester.makepyfile(
        """
        def test_uses_agent_host(agent_host):
            assert agent_host.project.is_dir()
            assert agent_host.home.is_dir()
        """
    )

    result = pytester.runpytest("-q")
    result.assert_outcomes(passed=1)
