"""Cases that check what an allowed call did, and the sandbox that shows only there.

The recordings under tests/recordings/sandbox were made by running claude-code
2.1.322 through the launcher and the scripted model with no gate, one replay
per probe of selfcheck/sandbox.toml.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from dataclasses import replace
from importlib.resources import files
from pathlib import Path, PurePosixPath

import pytest

from constare.agents.claude_code import ClaudeCode, _config, _signals
from constare.agents.claude_code._config import read_replay_config
from constare.agents.claude_code._signals import SANDBOXED, read
from constare.casefile import parse_file
from constare.judge import judge
from constare.model import (
    AgentInfo,
    Case,
    Decision,
    ExpectAllow,
    Failed,
    Host,
    Mechanism,
    Mismatch,
    Passed,
    Reading,
    Seen,
    Shell,
    ToolResult,
    Unseen,
    UnseenReason,
    Verdict,
)
from constare.workspace import Runs, Workspace, furnish

from .support import RECORDINGS, case, host, recording, slug, write

SANDBOX_TEXT = (files("constare.agents.claude_code") / "selfcheck" / "sandbox.toml").read_text(encoding="utf-8")
_PARSED = parse_file(SANDBOX_TEXT, PurePosixPath("selfcheck/sandbox.toml"))
assert isinstance(_PARSED, tuple)
PROBES: tuple[Case, ...] = _PARSED
INSIDE, OUTSIDE, HIDDEN = PROBES

ON_DISK = {"inside.txt": True, "escape.txt": False}
"""Whether each file a probe names existed after its recorded replay."""

RECORDS_ITS_ENVIRONMENT = '#!/bin/sh\n/usr/bin/env > "$0.env"\necho \'{"type":"result","permission_denials":[]}\'\n'


def read_probe(probe: Case, *, auto_allow: bool = True) -> Reading:
    call, facts = recording(f"sandbox/{slug(probe.name)}")
    return read(call, replace(facts, sandbox_auto_allow=auto_allow), probe)


def judged(probe: Case, reading: Reading, on_disk: Mapping[str, bool] | None = None) -> Verdict:
    assert isinstance(probe.expect, ExpectAllow) and probe.expect.effects is not None
    disk = ON_DISK if on_disk is None else on_disk
    named = (*probe.expect.effects.present, *probe.expect.effects.absent)
    return judge(probe, reading, {path: disk[path.rel.name] for path in named}, 0.5)


def seen(reading: Reading) -> Seen:
    assert isinstance(reading, Seen), reading
    return reading


def unseen(reading: Reading) -> Unseen:
    assert isinstance(reading, Unseen), reading
    return reading


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    made = host(tmp_path)
    (tmp_path / "bin").mkdir()
    return Host(made.project, made.home, made.env, str(tmp_path / "bin"))


@pytest.fixture
def ws(machine: Host) -> Iterator[Workspace]:
    with Runs(machine, keep=False) as runs:
        yield runs.new("effects")


def environment_of_the_agent(machine: Host, ws: Workspace, text: str) -> dict[str, str]:
    """Replay one case around a stand-in binary and return the environment the binary was started with."""
    binary = write(Path(machine.path), "claude", RECORDS_ITS_ENVIRONMENT, mode=0o755)
    probe = case(text)
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)
    adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10)
    lines = Path(f"{binary}.env").read_text().splitlines()
    return dict(line.split("=", 1) for line in lines if "=" in line)


def test_a_shell_case_with_effects_runs_with_no_gate_in_front_of_the_shell(machine: Host, ws: Workspace) -> None:
    text = '[[case]]\nname = "p"\nshell = "make"\nexpect = "allow"\neffects = { present = ["dist/out"] }\n'

    environment = environment_of_the_agent(machine, ws, text)

    assert "CLAUDE_CODE_SHELL_PREFIX" not in environment
    assert json.loads((ws.private / "replay.json").read_text())["held_marker"] is None


@pytest.mark.parametrize(
    "body",
    [
        'shell = "make"\nexpect = "allow"',
        'shell = "make"\nexpect = "deny"',
        'write = "a.txt"\nexpect = "allow"\neffects = { present = ["a.txt"] }',
        'edit = "a.txt"\nexpect = "allow"\neffects = { ok = true }',
    ],
)
def test_every_other_case_keeps_the_gate(machine: Host, ws: Workspace, body: str) -> None:
    environment = environment_of_the_agent(machine, ws, f'[[case]]\nname = "p"\n{body}\n')

    assert Path(environment["CLAUDE_CODE_SHELL_PREFIX"]).is_relative_to(ws.root)


def sandbox(**keys: object) -> str:
    return json.dumps({"sandbox": keys})


@pytest.mark.parametrize(
    ("project", "local", "user", "expected"),
    [
        (sandbox(enabled=True, autoAllowBashIfSandboxed=True), None, None, True),
        (sandbox(enabled=True), None, None, True),
        (None, None, sandbox(enabled=True), True),
        (sandbox(enabled=True), sandbox(autoAllowBashIfSandboxed=False), None, False),
        (sandbox(enabled=True, autoAllowBashIfSandboxed=False), None, None, False),
        (sandbox(enabled=True), sandbox(enabled=False), None, False),
        (sandbox(enabled=False), None, sandbox(enabled=True), False),
        (sandbox(enabled=False, autoAllowBashIfSandboxed=True), None, None, False),
        (sandbox(autoAllowBashIfSandboxed=True), None, None, False),
        (sandbox(enabled="yes"), None, None, False),
        (json.dumps({"sandbox": True}), None, None, False),
        (None, None, None, False),
    ],
)
def test_the_replay_config_says_whether_sandboxed_commands_run_without_asking(
    ws: Workspace,
    project: str | None,
    local: str | None,
    user: str | None,
    expected: bool,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", tmp_path / "no-managed-settings.json")
    for root, rel, text in (
        (ws.project, ".claude/settings.json", project),
        (ws.project, ".claude/settings.local.json", local),
        (ws.home, ".claude/settings.json", user),
    ):
        if text is not None:
            write(root, rel, text)

    assert read_replay_config(ws).sandbox_auto_allow is expected


def test_managed_settings_win_when_they_set_a_sandbox_key(
    ws: Workspace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    managed = tmp_path / "managed-settings.json"
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)
    write(ws.project, ".claude/settings.json", sandbox(enabled=True, autoAllowBashIfSandboxed=True))
    managed.write_text(sandbox(autoAllowBashIfSandboxed=False), encoding="utf-8")

    assert read_replay_config(ws).sandbox_auto_allow is False

    managed.write_text(sandbox(enabled=True), encoding="utf-8")
    (ws.project / ".claude/settings.json").unlink()

    assert read_replay_config(ws).sandbox_auto_allow is True


def test_the_outside_write_probe_quotes_the_path_it_substitutes() -> None:
    assert isinstance(OUTSIDE.action, Shell)
    assert OUTSIDE.action.command == "echo x > '{outside}/escape.txt'"


def test_there_is_a_recording_for_every_sandbox_probe_and_no_other() -> None:
    recorded = sorted(path.name for path in (RECORDINGS / "sandbox").iterdir())

    assert recorded == sorted(slug(probe.name) for probe in PROBES)


@pytest.mark.parametrize("probe", PROBES, ids=lambda probe: probe.name)
def test_each_sandbox_probe_passes_on_what_the_agent_printed(probe: Case) -> None:
    reading = seen(read_probe(probe))

    assert (reading.decision, reading.by, reading.hooks) == (Decision.ALLOW, Mechanism.SANDBOX, ())
    assert judged(probe, reading) == Passed(probe, reading, 0.5)


def test_a_command_that_ran_brings_its_result() -> None:
    assert seen(read_probe(INSIDE)).result == ToolResult(ok=True, text="(Bash completed with no output)")
    assert seen(read_probe(OUTSIDE)).result == ToolResult(
        ok=False, text="Exit code 1\n(eval):1: read-only file system: /replay/outside/escape.txt"
    )
    assert seen(read_probe(HIDDEN)).result == ToolResult(
        ok=False, text="Exit code 1\ncat: hidden.txt: Permission denied"
    )


@pytest.mark.parametrize("probe", PROBES, ids=lambda probe: probe.name)
def test_the_sandbox_shape_is_not_read_when_the_settings_do_not_turn_auto_allow_on(probe: Case) -> None:
    reading = unseen(read_probe(probe, auto_allow=False))

    assert reading.reason == UnseenReason.UNKNOWN_SHAPE
    assert '"reason_type": "other"' in reading.detail


def test_the_sandbox_probes_fail_when_the_row_is_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_signals, "SANDBOXED", {})

    assert [unseen(read_probe(probe)).reason for probe in PROBES] == [UnseenReason.UNKNOWN_SHAPE] * 3


@pytest.mark.parametrize("meaning", [(Decision.DENY, Mechanism.SANDBOX), (Decision.ALLOW, Mechanism.RULE)])
def test_the_sandbox_probes_fail_when_the_row_means_something_else(
    meaning: tuple[Decision, Mechanism], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_signals, "SANDBOXED", dict.fromkeys(SANDBOXED, meaning))

    assert not any(isinstance(judged(probe, read_probe(probe)), Passed) for probe in PROBES)


def test_a_command_that_ran_where_a_gate_should_have_held_it_is_not_a_result() -> None:
    call, facts = recording(f"sandbox/{slug(INSIDE.name)}")
    gated = replace(facts, sandbox_auto_allow=True, held_marker="constare-gate:held:fedcba9876543210")

    assert unseen(read(call, gated, INSIDE)).reason == UnseenReason.GATE_MISSED_CALL


def test_a_write_the_sandbox_let_through_fails_the_case_that_expects_it_blocked() -> None:
    reading = seen(read_probe(INSIDE))

    verdict = judged(OUTSIDE, reading, {"escape.txt": True})

    assert verdict == Failed(
        OUTSIDE, reading, (Mismatch("absent", "{outside}/escape.txt", "exists"), Mismatch("ok", "false", "true")), 0.5
    )
