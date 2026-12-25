from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_workspace_and_replay_import_without_fcntl_and_lock_fails_clearly() -> None:
    project = Path(__file__).resolve().parents[1]
    script = """
import builtins
import tempfile
from pathlib import Path

real_import = builtins.__import__

def import_without_fcntl(name, *args, **kwargs):
    if name == "fcntl":
        raise ModuleNotFoundError("No module named 'fcntl'")
    return real_import(name, *args, **kwargs)

builtins.__import__ = import_without_fcntl
import constare.cli
import constare.replay
from constare.model import Host
from constare.workspace import Runs

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    host = Host(project=root, home=root, env={"XDG_CACHE_HOME": str(root / "cache")}, path="")
    try:
        Runs(host, keep=False).__enter__()
    except NotImplementedError as error:
        assert "requires fcntl" in str(error)
    else:
        raise AssertionError("Runs should explain that locking requires fcntl")
    assert not (root / "cache").exists()
"""

    subprocess.run([sys.executable, "-c", script], cwd=project, check=True, capture_output=True, text=True)


def test_runs_fails_clearly_without_creating_cache_when_fcntl_lacks_flock() -> None:
    project = Path(__file__).resolve().parents[1]
    script = """
import sys
import tempfile
import types
from pathlib import Path

sys.modules["fcntl"] = types.ModuleType("fcntl")
from constare.model import Host
from constare.workspace import Runs

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    host = Host(project=root, home=root, env={"XDG_CACHE_HOME": str(root / "cache")}, path="")
    try:
        Runs(host, keep=False).__enter__()
    except NotImplementedError as error:
        assert "requires fcntl" in str(error)
    else:
        raise AssertionError("Runs should explain that locking requires fcntl")
    assert not (root / "cache").exists()
"""

    subprocess.run([sys.executable, "-c", script], cwd=project, check=True, capture_output=True, text=True)

