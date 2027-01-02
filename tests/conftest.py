from __future__ import annotations

import os
import shutil
from collections.abc import Iterator
from pathlib import Path

import pytest

from constare.model import Host
from constare.workspace import Runs, Workspace


@pytest.fixture(scope="session")
def agent_binary() -> Path:
    """The agent on PATH, resolved once. Tests that need it are skipped without it."""
    found = shutil.which("claude")
    if found is None:
        pytest.skip("the claude binary is not on PATH")
    return Path(found).resolve()


@pytest.fixture
def agent_host(tmp_path: Path, agent_binary: Path) -> Host:
    """A developer's machine for tests that start the agent.

    Replays go to `$XDG_CACHE_HOME/constare/runs` when `XDG_CACHE_HOME` is an
    absolute path; when unset (so `env={}`) or relative, `runs_dir()` routes
    replays to `tmp_path/home/.cache/constare/runs`.
    """
    _ = agent_binary
    project, home = tmp_path / "project", tmp_path / "home"
    project.mkdir()
    home.mkdir()
    cache = os.environ.get("XDG_CACHE_HOME", "")
    return Host(project=project, home=home, env={"XDG_CACHE_HOME": cache} if cache else {}, path=os.environ["PATH"])


@pytest.fixture
def agent_ws(agent_host: Host) -> Iterator[Workspace]:
    with Runs(agent_host, keep=False) as runs:
        yield runs.new("agent-test")


@pytest.fixture(scope="session")
def gemini_binary() -> Path:
    """The gemini binary on PATH, resolved once. Tests that need it are skipped without it."""
    found = shutil.which("gemini")
    if found is None:
        pytest.skip("the gemini binary is not on PATH")
    return Path(found).resolve()


@pytest.fixture
def gemini_host(tmp_path: Path, gemini_binary: Path) -> Host:
    _ = gemini_binary
    project, home = tmp_path / "project", tmp_path / "home"
    project.mkdir()
    home.mkdir()
    cache = os.environ.get("XDG_CACHE_HOME", "")
    return Host(project=project, home=home, env={"XDG_CACHE_HOME": cache} if cache else {}, path=os.environ["PATH"])


@pytest.fixture
def gemini_ws(gemini_host: Host) -> Iterator[Workspace]:
    with Runs(gemini_host, keep=False) as runs:
        yield runs.new("gemini-agent-test")
