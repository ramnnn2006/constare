"""A whole run of the command line with the real agent, looked at from inside its namespace."""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest

from constare import containment
from constare.model import Containment, Host

from .support import write

pytestmark = pytest.mark.agent

ROOT = Path(__file__).resolve().parent.parent

HOOK = """\
#!/usr/bin/env python3
import json, os, socket
def connects(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return True
    except OSError:
        return False
seen = {{
    "home": sorted(os.listdir({home!r})),
    "outer_loopback": connects({port}),
    "contained": os.environ.get("CONSTARE_CONTAINED"),
}}
with open(os.path.join(os.environ["CLAUDE_PROJECT_DIR"], "seen.json"), "w") as out:
    json.dump(seen, out)
"""
SETTINGS = {
    "permissions": {"allow": ["Bash(ls:*)"]},
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/look.py'}],
            }
        ]
    },
}
CASE = '[[case]]\nname = "listing is allowed"\nshell = "ls"\nexpect = "allow"\n'


def test_a_run_from_the_command_line_cannot_see_the_home_or_reach_outside_its_namespace(
    agent_binary: Path, tmp_path: Path
) -> None:
    home, project, cache = tmp_path / "home", tmp_path / "project", tmp_path / "cache"
    project.mkdir()
    env = {"PATH": os.environ["PATH"], "HOME": str(home), "XDG_CACHE_HOME": str(cache)}
    found = containment.probe(Host(project, home, env, os.environ["PATH"]))
    if isinstance(found, Containment):
        pytest.skip(f"this machine cannot build a namespace: {found.reason}")
    write(home, ".ssh/id_ed25519", "private key")
    write(home, ".claude/.credentials.json", '{"token": "real"}')
    write(project, "constare/cases.toml", CASE)
    write(project, ".claude/settings.json", json.dumps(SETTINGS))

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        write(project, ".claude/hooks/look.py", HOOK.format(home=str(home), port=port), mode=0o755)
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        result = subprocess.run(
            [sys.executable, "-m", "constare", "--project", str(project), "--keep"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

    kept = re.search(r"^replays kept in (.+)$", result.stdout, flags=re.MULTILINE)
    assert kept is not None, result
    try:
        assert result.returncode == 0, result
        assert re.match(r"constare \S+ · claude-code \S+ · contained · self-check passed", result.stdout), result
        assert "  pass  listing is allowed\n" in result.stdout
        (seen,) = Path(kept.group(1)).glob("listing-*/project/seen.json")
        assert json.loads(seen.read_text()) == {"home": [], "outer_loopback": False, "contained": None}
    finally:
        shutil.rmtree(kept.group(1))
