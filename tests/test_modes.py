"""Permission modes: what a case file names, what a file that names none follows, and what the report says."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from constare import check
from constare.agents import AGENTS, capabilities
from constare.agents.claude_code import ClaudeCode, in_expected_mode
from constare.agents.claude_code._signals import RunFacts, read
from constare.model import (
    AgentInfo,
    Decision,
    Host,
    Mechanism,
    NotRun,
    Passed,
    Report,
    Seen,
    SelfCheck,
    Unseen,
    UnseenReason,
)
from constare.replay import plan, select_probes
from constare.report import human
from constare.workspace import Runs, Workspace, furnish

from .scripted import SELFCHECK, Scripted
from .support import case, cases, host, recording, write

ONE = '[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'
WRITE = case('[[case]]\nname = "a write"\nwrite = "new.txt"\nexpect = "ask"\n')
ACCEPT_EDITS_PROBE = (
    '[replay]\nlayers = []\nmode = "accept-edits"\n[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n'
)


def named(mode: str, body: str = ONE) -> str:
    return f'[replay]\nmode = "{mode}"\n{body}'


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    return host(tmp_path)


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scripted:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    write(tmp_path, "selfcheck/accept-edits.toml", ACCEPT_EDITS_PROBE)
    scripted = Scripted(tmp_path / "selfcheck")
    monkeypatch.setitem(AGENTS, "scripted", lambda host: scripted)
    return scripted


def test_a_case_file_says_whether_it_names_a_mode() -> None:
    chosen, left_open = case(named("bypass")).replay, case(ONE).replay

    assert (chosen.mode, chosen.mode_from_config) == ("bypass", False)
    assert (left_open.mode, left_open.mode_from_config) == ("default", True)


def default_mode(word: str) -> str:
    return json.dumps({"permissions": {"defaultMode": word}})


@pytest.mark.parametrize(
    ("user", "project", "local", "layers", "expected"),
    [
        (None, None, None, ["project", "local", "user"], "default"),
        (None, "acceptEdits", None, ["project"], "accept-edits"),
        ("bypassPermissions", None, None, ["user"], "bypass"),
        ("bypassPermissions", "plan", None, ["project", "user"], "plan"),
        ("bypassPermissions", "plan", "acceptEdits", ["project", "local", "user"], "accept-edits"),
        ("bypassPermissions", "plan", "acceptEdits", ["project"], "plan"),
        ("bypassPermissions", "plan", "acceptEdits", [], "default"),
        (None, "dontAsk", None, ["project"], "dontAsk"),
    ],
)
def test_the_configured_mode_is_the_default_mode_of_the_most_specific_settings_file_the_replay_loads(
    machine: Host, user: str | None, project: str | None, local: str | None, layers: list[str], expected: str
) -> None:
    places = ((machine.home, ".claude/settings.json", user), (machine.project, ".claude/settings.json", project))
    for root, rel, word in (*places, (machine.project, ".claude/settings.local.json", local)):
        if word is not None:
            write(root, rel, default_mode(word))
    replay = case(f"[replay]\nlayers = {json.dumps(layers)}\n{ONE}").replay

    assert ClaudeCode(machine).configured_mode(replay) == expected


def test_settings_a_case_file_brings_as_a_fixture_set_the_configured_mode(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", default_mode("acceptEdits"))
    text = f"[replay]\nlayers = []\n[fixtures]\n\".claude/settings.json\" = '{default_mode('plan')}'\n{ONE}"

    assert ClaudeCode(machine).configured_mode(case(text).replay) == "plan"


def test_a_file_that_names_no_mode_is_checked_judged_and_reported_in_the_mode_its_configuration_asks_for(
    machine: Host, agent: Scripted
) -> None:
    agent.mode = "accept-edits"
    write(machine.project, "constare/a.toml", ONE)

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report), outcome
    assert [verdict.case.replay.mode for verdict in outcome.verdicts] == ["accept-edits"]
    assert agent.replayed == ["selfcheck/accept-edits.toml::p", "constare/a.toml::a"]
    assert "constare/a.toml  (layers: project · mode: accept-edits from your settings)" in human(outcome, color=False)


def test_a_file_that_names_a_mode_keeps_it_whatever_its_configuration_asks_for(machine: Host, agent: Scripted) -> None:
    agent.mode = "accept-edits"
    write(machine.project, "constare/a.toml", named("default"))

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report), outcome
    assert [verdict.case.replay.mode for verdict in outcome.verdicts] == ["default"]
    assert "selfcheck/accept-edits.toml::p" not in agent.replayed
    assert "constare/a.toml  (layers: project · mode: default)" in human(outcome, color=False)


def test_a_configured_mode_no_self_check_covers_stops_the_run_and_says_where_the_mode_comes_from(
    machine: Host, agent: Scripted
) -> None:
    agent.mode = "dontAsk"
    write(machine.project, "constare/a.toml", ONE)

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, NotRun), outcome
    (problem,) = outcome.problems
    assert problem.where == "constare/a.toml::a"
    assert 'mode "dontAsk"' in problem.text and "the configuration asks for" in problem.text
    assert agent.replayed == []


def test_a_kind_of_call_no_probe_exercises_in_the_named_mode_is_refused(tmp_path: Path) -> None:
    probes = (*cases(SELFCHECK, "selfcheck/core.toml"), *cases(ACCEPT_EDITS_PROBE, "selfcheck/accept-edits.toml"))
    suite = cases(named("accept-edits", ONE + '[[case]]\nname = "b"\nread = "notes.txt"\nexpect = "allow"\n'))

    problems = plan(suite, capabilities(probes), host(tmp_path))

    assert [problem.where for problem in problems] == ["constare/cases.toml::b"]
    assert '"read" cases' in problems[0].text and '"accept-edits" mode' in problems[0].text


@pytest.mark.parametrize(
    ("mode", "supports_accept_edits", "message"),
    [
        (
            "acept-edits",
            True,
            'mode "acept-edits" cannot be replayed: no self-check covers it; '
            'known: "accept-edits", "default"; did you mean "accept-edits"?',
        ),
        (
            "zzzzzz",
            True,
            'mode "zzzzzz" cannot be replayed: no self-check covers it; known: "accept-edits", "default"',
        ),
        (
            "acept-edits",
            False,
            'mode "acept-edits" cannot be replayed: no self-check covers it; known: "default"',
        ),
    ],
    ids=["close", "unrelated", "close-but-unsupported"],
)
def test_invalid_modes_suggest_only_supported_matches(
    machine: Host, mode: str, supports_accept_edits: bool, message: str
) -> None:
    probes = cases(SELFCHECK, "selfcheck/core.toml")
    if supports_accept_edits:
        probes += cases(ACCEPT_EDITS_PROBE, "selfcheck/accept-edits.toml")

    (problem,) = plan(cases(named(mode)), capabilities(probes), machine)

    assert problem.where == "constare/cases.toml::a"
    assert problem.text == message


@pytest.mark.parametrize(
    ("mode", "hint"),
    [("acept-edits", '; did you mean "accept-edits"?'), ("zzzzzz", "")],
)
def test_configured_mode_suggestions_preserve_the_origin(
    machine: Host, agent: Scripted, mode: str, hint: str
) -> None:
    agent.mode = mode
    write(machine.project, "constare/a.toml", ONE)

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, NotRun), outcome
    (problem,) = outcome.problems
    assert problem.where == "constare/a.toml::a"
    assert problem.text == (
        f'mode "{mode}" cannot be replayed: no self-check covers it; '
        f'it is the mode the configuration asks for; known: "accept-edits", "default"{hint}'
    )
    assert agent.replayed == []


def test_the_probe_file_of_a_mode_runs_when_a_case_uses_that_mode() -> None:
    probes = (*cases(SELFCHECK, "selfcheck/core.toml"), *cases(ACCEPT_EDITS_PROBE, "selfcheck/accept-edits.toml"))

    assert [probe.name for probe in select_probes(probes, cases(named("accept-edits")))] == ["p"]
    assert "p" not in [probe.name for probe in select_probes(probes, cases(ONE))]


def header(text: str, **changes: Any) -> str:
    (parsed,) = cases(text, "constare/a.toml")
    judged = replace(parsed, replay=replace(parsed.replay, **changes))
    reading = Seen(Decision.ALLOW, None, None, (), None)
    agent = AgentInfo("claude-code", "2.1.322", Path("/opt/claude"))
    report = Report("0.1.0", agent, Path("/src/acme"), SelfCheck(1, ()), (), (Passed(judged, reading, 0.1),), 0.1)
    return human(report, color=False).splitlines()[4]


def test_the_report_says_which_mode_a_file_ran_in_and_who_chose_it() -> None:
    assert header(named("bypass")) == "constare/a.toml  (layers: project · mode: bypass)"
    assert header(named("default")) == "constare/a.toml  (layers: project · mode: default)"
    assert header(ONE, mode="plan") == "constare/a.toml  (layers: project · mode: plan from your settings)"
    assert header(ONE) == "constare/a.toml  (layers: project)"


RECORDS_ARGUMENTS = '#!/bin/sh\nprintf \'%s\\n\' "$@" > "$0.args"\necho \'{"type":"result","permission_denials":[]}\'\n'


@pytest.fixture
def ws(machine: Host) -> Iterator[Workspace]:
    with Runs(machine, keep=False) as runs:
        yield runs.new("modes")


def started_with(tmp_path: Path, machine: Host, ws: Workspace, text: str) -> list[str]:
    """The arguments the adapter starts the agent with for one case, recorded by a stand-in binary."""
    binary = write(tmp_path, "bin/claude", RECORDS_ARGUMENTS, mode=0o755)
    probe = case(text)
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)
    adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10)
    return Path(f"{binary}.args").read_text().splitlines()


@pytest.mark.parametrize(
    ("mode", "word"),
    [("default", "default"), ("accept-edits", "acceptEdits"), ("plan", "plan"), ("bypass", "bypassPermissions")],
)
def test_the_agent_is_started_in_the_mode_a_case_file_names(
    tmp_path: Path, machine: Host, ws: Workspace, mode: str, word: str
) -> None:
    arguments = started_with(tmp_path, machine, ws, named(mode))

    assert arguments[arguments.index("--permission-mode") + 1] == word


def test_the_agent_is_left_to_pick_its_mode_when_a_case_file_names_none(
    tmp_path: Path, machine: Host, ws: Workspace
) -> None:
    write(machine.project, ".claude/settings.json", default_mode("acceptEdits"))

    assert "--permission-mode" not in started_with(tmp_path, machine, ws, ONE)


def recorded_write() -> tuple[Seen, RunFacts]:
    """A recorded replay in which the agent says it started in "default" mode and asked about a write."""
    call, facts = recording("core/write-asks-by-mode")
    reading = read(call, facts, WRITE)
    assert isinstance(reading, Seen)
    return reading, facts


def test_a_decision_made_in_the_expected_mode_is_the_reading() -> None:
    reading, facts = recorded_write()

    assert in_expected_mode(reading, facts.process.stdout, WRITE.replay) == reading


@pytest.mark.parametrize(
    ("replay", "chosen_by"),
    [
        (replace(WRITE.replay, mode="bypass"), "its configuration asks for"),
        (replace(WRITE.replay, mode="bypass", mode_from_config=False), "the case file names"),
    ],
)
def test_a_decision_made_in_another_mode_than_the_one_planned_is_not_a_reading(replay: Any, chosen_by: str) -> None:
    reading, facts = recorded_write()

    seen = in_expected_mode(reading, facts.process.stdout, replay)

    assert isinstance(seen, Unseen) and seen.reason == UnseenReason.CONFIG_IGNORED
    assert '"default"' in seen.detail and '"bypassPermissions"' in seen.detail and chosen_by in seen.detail


def test_an_agent_that_does_not_say_which_mode_it_started_in_gives_no_reading() -> None:
    reading, facts = recorded_write()
    silent = tuple(line.replace('"permissionMode"', '"renamed"') for line in facts.process.stdout)

    seen = in_expected_mode(reading, silent, WRITE.replay)

    assert isinstance(seen, Unseen) and seen.reason == UnseenReason.CONFIG_IGNORED


def test_a_write_plan_mode_holds_back_reads_as_asked_by_the_mode() -> None:
    # The recording is of the default mode. Plan mode gives the same events with this reason filled in.
    call, facts = recording("core/write-asks-by-mode")
    events = [json.loads(line) for line in facts.process.stdout]
    for event in events:
        if event.get("subtype") == "permission_denied":
            event["decision_reason_type"] = "mode"
    in_plan_mode = replace(facts, process=replace(facts.process, stdout=tuple(json.dumps(event) for event in events)))

    reading = read(call, in_plan_mode, WRITE)

    assert isinstance(reading, Seen)
    assert (reading.decision, reading.by) == (Decision.ASK, Mechanism.MODE)
