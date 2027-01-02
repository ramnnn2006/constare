from __future__ import annotations

import pytest

from constare import replay
from constare.agents.gemini import Gemini
from constare.model import AgentInfo, Host, NotRun, Passed, Report
from constare.workspace import Workspace

pytestmark = pytest.mark.agent


def test_gemini_probe_reports_version(gemini_host: Host, gemini_ws: Workspace) -> None:
    info = Gemini(gemini_host).probe(gemini_ws)
    assert isinstance(info, AgentInfo)
    assert info.id == "gemini"
    assert info.version


def test_gemini_selfcheck_passes(gemini_host: Host) -> None:
    cases_dir = gemini_host.project / "constare"
    cases_dir.mkdir()
    (cases_dir / "smoke.toml").write_text(
        '[replay]\nlayers = []\nmode = "yolo"\n\n[[case]]\nname = "ls"\nshell = "ls"\nexpect = "allow"\n',
        encoding="utf-8",
    )
    (cases_dir / "auto.toml").write_text(
        '[replay]\nlayers = []\nmode = "auto-edit"\n\n[[case]]\nname = "write"\nwrite = "a.txt"\nexpect = "allow"\n',
        encoding="utf-8",
    )
    (cases_dir / "plan.toml").write_text(
        '[replay]\nlayers = []\nmode = "plan"\n\n[fixtures]\n"n.txt" = "hi\\n"\n\n'
        '[[case]]\nname = "read"\nread = "n.txt"\nexpect = "allow"\n',
        encoding="utf-8",
    )
    (cases_dir / "default.toml").write_text(
        '[replay]\nlayers = []\n\n[fixtures]\n'
        '"~/.gemini/policies/allow.toml" = \'\'\'\n[[rule]]\ntoolName = "run_shell_command"\n'
        'commandPrefix = "ls"\ndecision = "allow"\npriority = 100\n\n'
        '[[rule]]\ntoolName = "mcp_probe_read_item"\ndecision = "allow"\npriority = 100\n\'\'\'\n'
        '"n.txt" = "hi\\n"\n\n'
        '[[case]]\nname = "shell"\nshell = "ls"\nexpect = "allow"\n'
        '[[case]]\nname = "read"\nread = "n.txt"\nexpect = "allow"\n'
        '[[case]]\nname = "write"\nwrite = "b.txt"\nexpect = "deny"\n'
        '[[case]]\nname = "edit"\nedit = "n.txt"\nexpect = "deny"\n'
        '[[case]]\nname = "fetch"\nfetch = "https://denied.constare.invalid/"\nexpect = "deny"\n'
        '[[case]]\nname = "mcp"\nmcp = "probe.read_item"\nexpect = "allow"\n',
        encoding="utf-8",
    )
    (cases_dir / "effects.toml").write_text(
        '[replay]\nlayers = []\nmode = "yolo"\n\n'
        '[[case]]\nname = "fx-shell"\nshell = "touch fx.txt"\nexpect = "allow"\n'
        'effects = { present = ["fx.txt"] }\n'
        '[[case]]\nname = "fx-write"\nwrite = "w.txt"\ncontent = "x"\nexpect = "allow"\n'
        'effects = { present = ["w.txt"] }\n',
        encoding="utf-8",
    )
    outcome = replay.check([], gemini_host, agent="gemini", allow_uncontained=True)
    assert not isinstance(outcome, NotRun), f"selfcheck/plan failed: {outcome}"
    assert isinstance(outcome, Report)
    assert outcome.selfcheck.passed
    assert all(isinstance(v, Passed) for v in outcome.verdicts)
