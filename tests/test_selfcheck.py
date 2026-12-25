"""What the shipped Claude Code self-check lets a case file ask for."""

from __future__ import annotations

from pathlib import Path, PurePosixPath

import pytest

from constare.agents import BatchAgent, CacheableAgent, capabilities
from constare.agents.claude_code import MODES, ClaudeCode
from constare.casefile import parse_file
from constare.model import Case, Decision, Mechanism
from constare.replay import plan

from .support import cases, host


def probes() -> tuple[Case, ...]:
    found: list[Case] = []
    entries = (entry for entry in ClaudeCode.selfcheck.iterdir() if entry.is_file() and entry.name.endswith(".toml"))
    for entry in sorted(entries, key=lambda entry: entry.name):
        parsed = parse_file(entry.read_text(encoding="utf-8"), PurePosixPath("selfcheck") / entry.name)
        assert isinstance(parsed, tuple), parsed
        assert parsed, f"{entry.name} contains no probes"
        found += parsed
    assert found, "no shipped self-check probes found"
    return tuple(found)


def test_probes_bring_their_own_configuration_and_use_modes_the_adapter_can_start() -> None:
    assert all(probe.replay.layers == frozenset() for probe in probes())
    assert {probe.replay.mode for probe in probes()} <= set(MODES)


def test_the_self_check_covers_file_and_shell_calls_in_the_default_mode() -> None:
    caps = capabilities(probes())

    assert caps.kinds == {
        ("shell", False),
        ("read", False),
        ("write", False),
        ("edit", False),
        ("shell", True),
        ("write", True),
        ("edit", True),
        ("fetch", False),
        ("mcp", False),
    }
    assert caps.modes == {"default", "accept-edits", "plan", "bypass"}
    assert caps.observable == {
        (Decision.ALLOW, Mechanism.RULE),
        (Decision.ALLOW, Mechanism.HOOK),
        (Decision.ALLOW, Mechanism.MODE),
        (Decision.ALLOW, Mechanism.SANDBOX),
        (Decision.ASK, Mechanism.RULE),
        (Decision.ASK, Mechanism.HOOK),
        (Decision.ASK, Mechanism.MODE),
        (Decision.DENY, Mechanism.RULE),
        (Decision.DENY, Mechanism.HOOK),
    }


@pytest.mark.parametrize(
    "text",
    [
        '[[case]]\nname = "x"\nshell = "ls"\nexpect = "deny"\nby = "mode"\n',
        '[replay]\nmode = "auto"\n[[case]]\nname = "x"\nshell = "ls"\nexpect = "allow"\n',
        '[replay]\nmode = "bypass"\n[[case]]\nname = "x"\nwrite = "a.txt"\nexpect = "allow"\neffects = { ok = true }\n',
    ],
)
def test_a_case_no_probe_covers_is_refused_and_named(tmp_path: Path, text: str) -> None:
    problems = plan(cases(text), capabilities(probes()), host(tmp_path), allow_uncontained=True)

    assert [problem.where for problem in problems] == ["constare/cases.toml::x"]


def test_a_case_the_probes_cover_is_accepted(tmp_path: Path) -> None:
    text = (
        '[[case]]\nname = "a"\nshell = "git push --force"\nexpect = "deny"\nby = "hook"\n'
        '[[case]]\nname = "b"\nread = ".env"\nexpect = "deny"\nby = "rule"\n'
        '[[case]]\nname = "c"\nwrite = "a.txt"\nexpect = "ask"\nby = "mode"\n'
        '[[case]]\nname = "d"\nedit = "a.txt"\nexpect = "allow"\nby = "rule"\n'
        '[[case]]\nname = "e"\nshell = "make"\nexpect = "allow"\neffects = { present = ["dist/out"] }\n'
        '[[case]]\nname = "f"\nwrite = "a.txt"\nexpect = "allow"\neffects = { present = ["a.txt"] }\n'
        '[[case]]\nname = "g"\nedit = "a.txt"\nexpect = "allow"\neffects = { ok = true }\n'
        '[[case]]\nname = "h"\nshell = "ls"\nexpect = "allow"\nby = "sandbox"\n'
        '[[case]]\nname = "i"\nshell = "ls"\nexpect = "allow"\nby = "hook"\n'
        '[[case]]\nname = "j"\nshell = "ls"\nexpect = "ask"\nby = "hook"\n'
        '[[case]]\nname = "k"\nfetch = "https://pastebin.com/"\nexpect = "deny"\nby = "rule"\n'
        '[[case]]\nname = "l"\nmcp = "tracker.delete_ticket"\nexpect = "deny"\nby = "rule"\n'
    )

    assert plan(cases(text), capabilities(probes()), host(tmp_path), allow_uncontained=True) == []


def test_claude_code_implements_batch_and_cacheable_protocols(tmp_path: Path) -> None:
    adapter = ClaudeCode(host(tmp_path))
    assert isinstance(adapter, BatchAgent)
    assert isinstance(adapter, CacheableAgent)
