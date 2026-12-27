"""The flow from case files to an outcome, with a scripted agent behind the seam."""

from __future__ import annotations

import json
import os
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from constare import check
from constare.agents import AGENTS, BatchAgent, CacheableAgent, capabilities
from constare.casefile import parse_target
from constare.model import (
    CONTAINED,
    AgentInfo,
    Case,
    CaseId,
    Containment,
    Decision,
    Edit,
    ExitCode,
    ExpectAllow,
    Failed,
    Host,
    Layer,
    Mechanism,
    Note,
    NotRun,
    Passed,
    Problem,
    Read,
    Reading,
    ReplayPath,
    ReplaySettings,
    Report,
    Root,
    Seen,
    SourcePath,
    ToolResult,
    Unknown,
    Unseen,
    UnseenReason,
    Write,
)
from constare.replay import (
    _is_readonly,
    _selfcheck_cache_key,
    _work_units,
    cache_dir,
    in_configured_modes,
    plan,
    run,
    run_selfcheck,
    select_probes,
)
from constare.workspace import Runs, Workspace, runs_dir

from .scripted import SELFCHECK, Scripted, answer
from .support import cases, host, write


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    return host(tmp_path)


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scripted:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    scripted = Scripted(tmp_path / "selfcheck")
    monkeypatch.setitem(AGENTS, "scripted", lambda host: scripted)
    return scripted


def one(name: str, body: str) -> str:
    return f'[[case]]\nname = "{name}"\n{body}\n'


def test_cases_are_judged_in_file_order_whatever_order_they_finish_in(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/b.toml", one("b", 'shell = "touch x"\nexpect = "deny"'))
    write(
        machine.project,
        "constare/a.toml",
        one("slow first", 'shell = "ls"\nexpect = "allow"') + one("second", 'shell = "ls -la"\nexpect = "deny"'),
    )

    outcome = check([], machine, agent="scripted", jobs=4)

    assert isinstance(outcome, Report)
    assert [(type(verdict), verdict.case.id) for verdict in outcome.verdicts] == [
        (Passed, "constare/a.toml::slow first"),
        (Failed, "constare/a.toml::second"),
        (Passed, "constare/b.toml::b"),
    ]
    assert outcome.exit_code == ExitCode.FAILED
    assert (outcome.agent.version, outcome.project, outcome.kept) == ("1.2.3", machine.project, None)


def test_the_self_check_runs_first_and_through_the_same_agent(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    outcome = check([], machine, agent="scripted", jobs=1)

    assert isinstance(outcome, Report)
    assert (outcome.selfcheck.probes, outcome.selfcheck.passed) == (3, True)
    assert agent.replayed == [
        "selfcheck/core.toml::probe allow",
        "selfcheck/core.toml::probe deny",
        "selfcheck/core.toml::probe read",
        "constare/a.toml::a",
    ]


def test_a_failed_probe_stops_the_run_before_any_case(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    agent.answer = lambda case: Seen(Decision.ALLOW, Mechanism.RULE, None, (), None)

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, NotRun)
    assert outcome.exit_code == ExitCode.NOT_RUN
    assert outcome.selfcheck is not None
    assert [failure.case.name for failure in outcome.selfcheck.failures] == ["probe deny", "probe read"]
    assert not any(replayed.startswith("constare/") for replayed in agent.replayed)


def test_a_probe_that_cannot_be_observed_fails_the_self_check(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    agent.answer = lambda case: Unseen(UnseenReason.NO_REQUESTS, "nothing reached the scripted model")

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, NotRun)
    assert outcome.selfcheck is not None
    assert all(isinstance(failure, Unknown) for failure in outcome.selfcheck.failures)
    assert len(outcome.selfcheck.failures) == 3


def test_unknown_cases_without_failures_exit_2(machine: Host, agent: Scripted) -> None:
    write(
        machine.project,
        "constare/a.toml",
        one("a", 'shell = "ls"\nexpect = "allow"') + one("b", 'shell = "sleep 100"\nexpect = "allow"'),
    )

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report)
    assert [type(verdict) for verdict in outcome.verdicts] == [Passed, Unknown]
    assert outcome.exit_code == ExitCode.UNKNOWN


def test_every_case_passing_exits_0(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = ["ls", "ls -la"]\nexpect = "allow"\nby = "rule"'))

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report)
    assert outcome.exit_code == ExitCode.PASSED


def not_run(outcome: object) -> list[tuple[str, str]]:
    assert isinstance(outcome, NotRun), outcome
    assert outcome.exit_code == ExitCode.NOT_RUN
    return [(problem.where, problem.text) for problem in outcome.problems]


def test_an_invalid_case_file_stops_the_run_and_names_the_file_and_key(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/bad.toml", one("a", 'shell = "ls"\nexpct = "allow"\nexpect = "allow"'))
    write(machine.project, "constare/good.toml", one("b", 'shell = "ls"\nexpect = "allow"'))

    problems = not_run(check([], machine, agent="scripted"))

    assert [where for where, _ in problems] == ['constare/bad.toml: case 1 ("a")']
    assert '"expct"' in problems[0][1]
    assert agent.replayed == []


def test_empty_case_files_are_named_when_nothing_can_run(machine: Host, agent: Scripted) -> None:
    files = ["constare/empty.toml", "constare/later.toml"]
    write(machine.project, files[0], "")
    write(machine.project, files[1], "# planned\n")
    targets = [parse_target(name, machine.project) for name in files]

    problems = not_run(check(targets, machine, agent="scripted"))

    assert problems == [(f"{name}: file", "no cases found") for name in files]
    assert agent.replayed == []


def test_a_project_without_cases_is_not_a_pass(machine: Host, agent: Scripted) -> None:
    problems = not_run(check([], machine, agent="scripted"))

    assert len(problems) == 1 and "no cases" in problems[0][1]
    assert agent.replayed == []


def test_a_broken_self_check_file_stops_the_run(machine: Host, agent: Scripted, tmp_path: Path) -> None:
    write(tmp_path, "selfcheck/zzz-broken.toml", "[[case]\n")
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    problems = not_run(check([], machine, agent="scripted"))

    assert len(problems) == 1
    assert "selfcheck/zzz-broken.toml" in problems[0][0]
    assert agent.replayed == []


def test_an_unknown_agent_is_refused(machine: Host) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    problems = not_run(check([], machine, agent="nonesuch"))

    assert "nonesuch" in problems[0][1] and "claude-code" in problems[0][1]


@pytest.mark.parametrize(
    ("body", "missing"),
    [
        ('fetch = "https://example.com/"\nexpect = "deny"', '"fetch"'),
        ('mcp = "tracker.read"\nexpect = "allow"', '"mcp"'),
        ('write = "a.txt"\nexpect = "ask"', '"write"'),
        ('shell = "make"\nexpect = "allow"\neffects = { ok = true }', "effects"),
        ('shell = "ls"\nexpect = "ask"\nby = "hook"', '"ask" by "hook"'),
        ('shell = "ls"\nexpect = "allow"\nby = "sandbox"', '"allow" by "sandbox"'),
    ],
)
def test_a_case_the_self_check_does_not_cover_is_refused_by_name(
    machine: Host, agent: Scripted, body: str, missing: str
) -> None:
    write(
        machine.project, "constare/a.toml", one("covered", 'shell = "ls"\nexpect = "allow"') + one("not covered", body)
    )

    problems = not_run(check([], machine, agent="scripted"))

    assert [where for where, _ in problems] == ["constare/a.toml::not covered"]
    assert missing in problems[0][1]
    assert agent.replayed == []


def test_a_mode_the_self_check_does_not_cover_is_refused(machine: Host, agent: Scripted) -> None:
    write(
        machine.project, "constare/a.toml", '[replay]\nmode = "bypass"\n' + one("a", 'shell = "ls"\nexpect = "allow"')
    )

    problems = not_run(check([], machine, agent="scripted"))

    assert [where for where, _ in problems] == ["constare/a.toml::a"]
    assert '"bypass"' in problems[0][1] and '"default"' in problems[0][1]


def test_an_include_that_does_not_exist_is_refused(machine: Host, agent: Scripted) -> None:
    write(machine.project, "scripts/guard.py", "")
    text = '[replay]\ninclude = ["scripts/guard.py", "scripts/gaurd.py", "~/bin/tool"]\n'
    write(machine.project, "constare/a.toml", text + one("a", 'shell = "ls"\nexpect = "allow"'))

    problems = not_run(check([], machine, agent="scripted"))

    assert [text for _, text in problems] == ['"scripts/gaurd.py" does not exist', '"~/bin/tool" does not exist']
    assert all(where.startswith("constare/a.toml") for where, _ in problems)


def test_an_include_that_is_not_a_regular_file_is_refused(machine: Host, agent: Scripted) -> None:
    scripts = machine.project / "scripts"
    scripts.mkdir()
    os.mkfifo(scripts / "pipe")
    text = '[replay]\ninclude = ["scripts"]\n' + one("a", 'shell = "ls"\nexpect = "allow"')
    write(machine.project, "constare/a.toml", text)

    problems = not_run(check([], machine, agent="scripted"))

    assert problems == [("constare/a.toml: [replay].include", '"scripts" cannot be copied: pipe is not a regular file')]
    assert agent.replayed == []


def test_an_action_inside_a_fixture_is_refused(machine: Host, agent: Scripted) -> None:
    text = '[fixtures]\n"docs" = "not a directory\\n"\n' + one("a", 'read = "docs/a.txt"\nexpect = "ask"')
    write(machine.project, "constare/a.toml", text)

    problems = not_run(check([], machine, agent="scripted"))

    assert problems == [("constare/a.toml::a", 'fixture "docs" is a file, and "docs/a.txt" is inside it')]
    assert agent.replayed == []


def test_a_fixture_cannot_replace_an_included_directory(machine: Host, agent: Scripted) -> None:
    write(machine.project, "scripts/ok.sh", "echo ok\n")
    text = '[replay]\ninclude = ["scripts"]\n[fixtures]\n"scripts" = "nope\\n"\n' + one(
        "a", 'shell = "ls"\nexpect = "allow"'
    )
    write(machine.project, "constare/a.toml", text)

    problems = not_run(check([], machine, agent="scripted"))

    assert problems == [
        ("constare/a.toml: [fixtures]", '"scripts" is an included directory, so a fixture cannot replace it')
    ]
    assert agent.replayed == []


def test_a_replay_the_agent_cannot_make_faithful_stops_the_run(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    agent.problems = [Problem("constare/a.toml", "a hook needs a file the replay lacks")]

    assert not_run(check([], machine, agent="scripted")) == [
        ("constare/a.toml", "a hook needs a file the replay lacks")
    ]
    assert agent.replayed == []


def test_an_agent_that_cannot_be_found_stops_the_run(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    agent.info = Problem("scripted", "the binary was not found on PATH")

    assert not_run(check([], machine, agent="scripted")) == [("scripted", "the binary was not found on PATH")]
    assert agent.replayed == []


def test_each_case_file_is_inspected_once_and_its_notes_reach_the_report(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = ["ls", "ls -la"]\nexpect = "allow"'))
    write(machine.project, "constare/b.toml", one("b", 'shell = "ls"\nexpect = "allow"'))
    agent.notes = [Note("", "")]

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report)
    assert outcome.notes == (Note("constare/a.toml", "2 cases"), Note("constare/b.toml", "1 cases"))


def test_each_case_gets_a_workspace_of_its_own_with_its_layers(machine: Host, agent: Scripted) -> None:
    text = '[replay]\nlayers = ["project", "user"]\n' + one("a", 'shell = ["ls", "ls -la"]\nexpect = "allow"')
    write(machine.project, "constare/a.toml", text)

    check([], machine, agent="scripted", jobs=1)

    user_cases = [(name, layers) for name, layers in agent.installed if layers]
    assert [layers for _, layers in user_cases] == [frozenset({Layer.PROJECT, Layer.USER})] * 2
    assert len({name for name, _ in agent.installed}) == len(agent.installed) == 5


def test_targets_narrow_the_run(machine: Host, agent: Scripted) -> None:
    write(
        machine.project,
        "constare/a.toml",
        one("a", 'shell = "ls"\nexpect = "allow"') + one("b", 'shell = "ls"\nexpect = "deny"'),
    )

    outcome = check([parse_target("constare/a.toml::a", machine.project)], machine, agent="scripted")

    assert isinstance(outcome, Report)
    assert [verdict.case.name for verdict in outcome.verdicts] == ["a"]
    assert outcome.exit_code == ExitCode.PASSED


def test_replays_are_removed_unless_kept(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    removed = check([], machine, agent="scripted")
    kept = check([], machine, agent="scripted", keep=True)

    assert isinstance(removed, Report) and isinstance(kept, Report)
    runs = Path(machine.env["XDG_CACHE_HOME"]) / "constare" / "runs"
    assert kept.kept is not None and kept.kept.parent == runs
    assert [path.name for path in runs.iterdir() if path.is_dir()] == [kept.kept.name]
    assert sorted(path.name.rsplit("-", 1)[0] for path in kept.kept.iterdir() if path.is_dir()) == [
        "a",
        "probe",
        "probe-allow",
        "probe-deny",
        "probe-read",
    ]


def test_capabilities_are_what_the_self_check_cases_exercise() -> None:
    caps = capabilities(cases(SELFCHECK, "selfcheck/core.toml"))

    assert caps.kinds == {("shell", False), ("read", False)}
    assert caps.modes == {"default"}
    assert caps.observable == {(Decision.ALLOW, Mechanism.RULE), (Decision.DENY, Mechanism.RULE)}


def test_probe_files_are_selected_whole_by_what_the_suite_uses() -> None:
    shell_probes = cases(
        one("p1", 'shell = "ls"\nexpect = "allow"') + one("p2", 'read = "a"\nexpect = "ask"'), "selfcheck/a.toml"
    )
    edit_probes = cases(one("p3", 'edit = "a"\nexpect = "ask"'), "selfcheck/b.toml")
    suite = cases(one("mine", 'read = "x"\nexpect = "deny"'))

    assert [probe.name for probe in select_probes((*shell_probes, *edit_probes), suite)] == ["p1", "p2"]


def test_a_kind_covered_only_with_effects_is_not_described_as_having_them(tmp_path: Path) -> None:
    probes = cases(
        one("p", 'shell = "make"\nexpect = "allow"\neffects = { ok = true }'), "selfcheck/effects.toml"
    )
    suite = cases(one("mine", 'shell = "ls"\nexpect = "allow"'))

    (problem,) = plan(suite, capabilities(probes), host(tmp_path))

    assert "without effects" in problem.text
    assert "with effects" not in problem.text


def test_the_file_that_covers_a_claimed_mechanism_is_selected_with_its_probes() -> None:
    shell_probes = cases(one("p1", 'shell = "ls"\nexpect = "allow"\nby = "rule"'), "selfcheck/core.toml")
    sandbox_probes = cases(
        one("sand", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"\neffects = { ok = true }'),
        "selfcheck/sandbox.toml",
    )
    suite = cases(one("mine", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"'))

    assert [probe.name for probe in select_probes((*shell_probes, *sandbox_probes), suite)] == ["p1", "sand"]


def test_an_effects_probe_pulled_in_with_its_file_does_not_run_outside_the_namespace(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    write(
        tmp_path,
        "selfcheck/core.toml",
        SELFCHECK + one("lands", 'shell = "make"\nexpect = "allow"\neffects = { ok = true }'),
    )
    write(machine.project, "constare/a.toml", one("mine", 'shell = "ls"\nexpect = "allow"'))

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, Report)
    assert "selfcheck/core.toml::lands" not in agent.replayed
    assert "constare/a.toml::mine" in agent.replayed


def test_a_mechanism_whose_probes_check_effects_is_not_judged_outside_the_namespace(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    write(
        tmp_path,
        "selfcheck/sandbox.toml",
        one("sand", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"\neffects = { ok = true }'),
    )
    write(machine.project, "constare/a.toml", one("mine", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"'))

    outcome = check([], machine, agent="scripted")

    assert isinstance(outcome, NotRun)
    assert outcome.problems[0].where == "constare/a.toml::mine"
    assert "namespace" in outcome.problems[0].text
    assert agent.replayed == []


def test_those_probes_run_before_the_case_is_judged_when_the_namespace_is_in_use(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    write(
        tmp_path,
        "selfcheck/sandbox.toml",
        one("sand", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"\neffects = { ok = true }'),
    )
    write(machine.project, "constare/a.toml", one("mine", 'shell = "ls"\nexpect = "allow"\nby = "sandbox"'))

    def allow_sandboxed(case: Case) -> Reading:
        if case.name == "sand":
            return Seen(Decision.ALLOW, Mechanism.SANDBOX, None, (), ToolResult(ok=True, text="ok"))
        return answer(case)

    agent.answer = allow_sandboxed
    outcome = check([], replace(machine, contained=CONTAINED), agent="scripted")

    assert isinstance(outcome, Report)
    sand, mine = "selfcheck/sandbox.toml::sand", "constare/a.toml::mine"
    assert sand in agent.replayed and mine in agent.replayed
    assert agent.replayed.index(sand) < agent.replayed.index(mine)


def test_a_probe_failure_keeps_the_directory_it_names(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    agent.info = Problem("scripted", "the binary was not found on PATH")

    outcome = check([], machine, agent="scripted", keep=True)

    assert isinstance(outcome, NotRun)
    assert outcome.kept is not None and outcome.kept.is_dir()
    assert not (outcome.kept / ".lock").exists()


def test_an_include_that_cannot_be_read_is_refused(machine: Host, agent: Scripted) -> None:
    secret = write(machine.project, "secret.txt", "nope", mode=0)
    text = '[replay]\ninclude = ["secret.txt"]\n' + one("a", 'shell = "ls"\nexpect = "allow"')
    write(machine.project, "constare/a.toml", text)

    try:
        problems = not_run(check([], machine, agent="scripted"))
    finally:
        secret.chmod(0o600)

    assert problems == [("constare/a.toml: [replay].include", '"secret.txt" cannot be read')]
    assert agent.replayed == []


def test_dangling_include_symlink_with_read_is_refused_by_plan(machine: Host, agent: Scripted, tmp_path: Path) -> None:
    (machine.project / "scripts").mkdir()
    victim = tmp_path / "host_victim.txt"
    (machine.project / "scripts" / "link.txt").symlink_to(victim)
    text = '[replay]\ninclude = ["scripts"]\n' + one("r", 'read = "scripts/link.txt"\nexpect = "ask"')
    write(machine.project, "constare/a.toml", text)

    problems = not_run(check([], machine, agent="scripted"))

    assert problems[0][0] == "constare/a.toml::r"
    assert not victim.exists()
    assert agent.replayed == []


def test_plan_rejects_include_file_conflicts_symlink_fifo_and_readonly_overwrite(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    write(machine.project, "foo.txt", "file\n")
    write(machine.project, "ro.txt", "readonly\n", mode=0o444)
    fifo_dir = tmp_path / "fifo_dir"
    fifo_dir.mkdir()
    os.mkfifo(fifo_dir / "pipe")
    (machine.project / "sym_dir").symlink_to(fifo_dir)

    try:
        write(
            machine.project,
            "constare/file_fixture.toml",
            '[replay]\ninclude = ["foo.txt"]\n[fixtures]\n"foo.txt/bar" = "x"\n'
            + one("a", 'shell = "ls"\nexpect = "allow"'),
        )
        assert not_run(check([parse_target("constare/file_fixture.toml", machine.project)], machine, agent="scripted"))

        write(
            machine.project,
            "constare/file_read.toml",
            '[replay]\ninclude = ["foo.txt"]\n' + one("a", 'read = "foo.txt/bar"\nexpect = "ask"'),
        )
        assert not_run(check([parse_target("constare/file_read.toml", machine.project)], machine, agent="scripted"))

        write(
            machine.project,
            "constare/sym_fifo.toml",
            '[replay]\ninclude = ["sym_dir"]\n' + one("a", 'shell = "ls"\nexpect = "allow"'),
        )
        problems = not_run(check([parse_target("constare/sym_fifo.toml", machine.project)], machine, agent="scripted"))
        assert "pipe is not a regular file" in problems[0][1]

        write(
            machine.project,
            "constare/ro_overwrite.toml",
            '[replay]\ninclude = ["ro.txt"]\n[fixtures]\n"ro.txt" = "new"\n'
            + one("a", 'shell = "ls"\nexpect = "allow"'),
        )
        problems = not_run(
            check([parse_target("constare/ro_overwrite.toml", machine.project)], machine, agent="scripted")
        )
        assert "read-only" in problems[0][1]
    finally:
        (machine.project / "ro.txt").chmod(0o644)


def _ran(case: Case) -> Reading:
    reading = answer(case)
    if case.checks_effects and isinstance(reading, Seen) and reading.decision is Decision.ALLOW:
        return replace(reading, result=ToolResult(True, ""))
    return reading


class BatchAndCacheScripted(Scripted):
    def __init__(self, selfcheck: Path) -> None:
        super().__init__(selfcheck, _ran)
        self.batches: list[list[str]] = []
        self.batch_infos: list[AgentInfo | None] = []
        self.cache_token: str | None = "v1"

    def cache_key(self, info: AgentInfo, probes: Sequence[Case]) -> str | None:
        return self.cache_token

    def replay_batch(
        self,
        ws: Workspace,
        cases: Sequence[Case],
        layers: tuple[Layer, ...],
        mode: str,
        *,
        info: AgentInfo | None = None,
        timeout: float | None = None,
    ) -> list[Reading]:
        with self._lock:
            self.batches.append([c.id for c in cases])
            self.batch_infos.append(info)
        return [self.answer(c) for c in cases]


def test_replay_batch_groups_compatible_cases_and_selfcheck_cache_hits_and_bypasses(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(
        tmp_path,
        "selfcheck/core.toml",
        SELFCHECK
        + one("probe effects", 'shell = "ls"\nexpect = "allow"\neffects = { ok = true }')
        + one("probe edit", 'edit = "x.txt"\nexpect = "ask"')
        + one("probe write", 'write = "y.txt"\nexpect = "ask"'),
    )
    batched = BatchAndCacheScripted(tmp_path / "selfcheck")
    batched.info = AgentInfo("scripted", "1.2.3", write(tmp_path, "bin/scripted", "fake"))
    monkeypatch.setitem(AGENTS, "scripted", lambda host: batched)
    assert isinstance(batched, BatchAgent) and isinstance(batched, CacheableAgent)

    write(
        machine.project,
        "constare/a.toml",
        one("s1", 'shell = "ls"\nexpect = "allow"')
        + one("s2", 'shell = "touch x"\nexpect = "deny"')
        + one("r1", 'read = "notes.txt"\nexpect = "ask"')
        + one("e1", 'edit = "notes.txt"\nexpect = "ask"')
        + one("w_claude", 'write = ".claude/settings.json"\nexpect = "ask"')
        + one("eff", 'shell = "ls"\nexpect = "allow"\neffects = { ok = true }'),
    )

    first = check([], machine, agent="scripted", allow_uncontained=True)
    assert isinstance(first, Report)
    assert [v.case.name for v in first.verdicts] == ["s1", "s2", "r1", "e1", "w_claude", "eff"]
    assert ["constare/a.toml::s1", "constare/a.toml::s2", "constare/a.toml::r1"] in batched.batches
    assert batched.batch_infos and all(seen_info == batched.info for seen_info in batched.batch_infos)
    assert "constare/a.toml::e1" in batched.replayed
    assert "constare/a.toml::w_claude" in batched.replayed
    assert "constare/a.toml::eff" in batched.replayed
    assert any(b[0].startswith("selfcheck/") for b in batched.batches)

    batched.batches.clear()
    batched.replayed.clear()
    second = check([], machine, agent="scripted", allow_uncontained=True)
    assert isinstance(second, Report)
    assert not any(b[0].startswith("selfcheck/") for b in batched.batches)
    assert "selfcheck/core.toml::probe effects" not in batched.replayed

    batched.batches.clear()
    batched.replayed.clear()
    uncached = check([], machine, agent="scripted", allow_uncontained=True, cache=False)
    assert isinstance(uncached, Report)
    assert any(b[0].startswith("selfcheck/") for b in batched.batches)

    batched.batches.clear()
    batched.replayed.clear()
    batched.cache_token = None
    unkeyed = check([], machine, agent="scripted", allow_uncontained=True)
    assert isinstance(unkeyed, Report)
    assert any(b[0].startswith("selfcheck/") for b in batched.batches)

    cached_dir = cache_dir(machine)
    assert cached_dir.is_dir()
    assert not cached_dir.is_relative_to(runs_dir(machine))
    for cache_file in cached_dir.glob("*.json"):
        cache_file.write_text("[]", encoding="utf-8")
    batched.batches.clear()
    corrupt_cache = check([], machine, agent="scripted", allow_uncontained=True)
    assert isinstance(corrupt_cache, Report)
    assert any(b[0].startswith("selfcheck/") for b in batched.batches)


def test_plan_rejects_readonly_include_dir_and_write_edit_through_included_symlink(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(
        tmp_path,
        "selfcheck/core.toml",
        SELFCHECK + one("pw", 'write = "w.txt"\nexpect = "ask"') + one("pe", 'edit = "e.txt"\nexpect = "ask"'),
    )
    monkeypatch.setitem(AGENTS, "scripted", lambda host: Scripted(tmp_path / "selfcheck"))
    ro_dir = machine.project / "ro_dir"
    ro_dir.mkdir(mode=0o555)
    secret = tmp_path / "host_secret"
    write(secret, "existing.txt", "secret\n")
    (machine.project / "scripts").mkdir()
    (machine.project / "scripts" / "sub").symlink_to(secret)
    try:
        write(
            machine.project,
            "constare/ro_dir.toml",
            '[replay]\ninclude = ["ro_dir"]\n' + one("r", 'read = "ro_dir/missing.txt"\nexpect = "ask"'),
        )
        problems = not_run(check([parse_target("constare/ro_dir.toml", machine.project)], machine, agent="scripted"))
        assert [where for where, _ in problems] == ["constare/ro_dir.toml::r"]
        assert "read-only" in problems[0][1]

        write(
            machine.project,
            "constare/sym_write.toml",
            '[replay]\ninclude = ["scripts"]\n'
            + one("w", 'write = "scripts/sub/new.txt"\nexpect = "ask"')
            + one("e", 'edit = "scripts/sub/existing.txt"\nexpect = "ask"'),
        )
        problems = not_run(check([parse_target("constare/sym_write.toml", machine.project)], machine, agent="scripted"))
        assert [where for where, _ in problems] == ["constare/sym_write.toml::w", "constare/sym_write.toml::e"]
        assert all("symlink" in text for _, text in problems)
    finally:
        ro_dir.chmod(0o755)


def test_enter_returning_problem_stops_run_and_none_proceeds(machine: Host, agent: Scripted) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    problems = not_run(check([], machine, agent="scripted", enter=lambda _: Problem("namespace", "denied")))
    assert problems == [("namespace", "denied")]
    assert agent.replayed == []

    entered: list[int] = []

    def record_enter(cs: Sequence[Case]) -> Problem | None:
        entered.append(len(cs))
        return None

    outcome = check([], machine, agent="scripted", enter=record_enter)
    assert isinstance(outcome, Report)
    assert entered == [1]


def test_select_probes_does_not_mask_runnable_probe_behind_dropped_effects_probe(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    core_text = SELFCHECK + one("hook eff", 'shell = "ls"\nexpect = "allow"\nby = "hook"\neffects = { ok = true }')
    hooks_text = one("hook plain", 'read = "h.txt"\nexpect = "allow"\nby = "hook"')
    suite_text = one("mine", 'shell = "ls"\nexpect = "allow"\nby = "hook"')
    write(tmp_path, "selfcheck/core.toml", core_text)
    write(tmp_path, "selfcheck/hooks.toml", hooks_text)
    write(machine.project, "constare/a.toml", suite_text)

    selected = select_probes(
        (*cases(core_text, "selfcheck/core.toml"), *cases(hooks_text, "selfcheck/hooks.toml")),
        cases(suite_text),
        machine,
        allow_uncontained=False,
    )
    assert "hook plain" in [probe.name for probe in selected]

    agent.answer = lambda case: (
        Seen(Decision.ALLOW, Mechanism.HOOK, None, (), None) if case.expect.by is Mechanism.HOOK else answer(case)
    )
    outcome = check([], machine, agent="scripted")
    assert isinstance(outcome, Report)
    assert "selfcheck/hooks.toml::hook plain" in agent.replayed
    assert "selfcheck/core.toml::hook eff" not in agent.replayed


def test_selfcheck_cases_skips_toml_dir_and_reports_invalid_utf8(
    machine: Host, agent: Scripted, tmp_path: Path
) -> None:
    (tmp_path / "selfcheck" / "dir.toml").mkdir()
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    assert isinstance(check([], machine, agent="scripted"), Report)

    (tmp_path / "selfcheck" / "bad.toml").write_bytes(b"\xff\xfe")
    problems = not_run(check([], machine, agent="scripted"))
    assert len(problems) == 1 and "selfcheck/bad.toml" in problems[0][0]


def test_interleaved_cases_preserve_order_and_group_by_file(machine: Host, agent: Scripted) -> None:
    a_cases = cases(
        one("a1", 'shell = "ls"\nexpect = "allow"') + one("a2", 'shell = "ls -la"\nexpect = "allow"'),
        "constare/a.toml",
    )
    b_cases = cases(one("b1", 'shell = "ls"\nexpect = "allow"'), "constare/b.toml")
    interleaved = (a_cases[0], b_cases[0], a_cases[1])
    agent.mode = "accept-edits"
    seen_calls: list[ReplaySettings] = []
    orig_configured = agent.configured_mode

    def tracking_mode(replay: ReplaySettings) -> str:
        seen_calls.append(replay)
        return orig_configured(replay)

    agent.configured_mode = tracking_mode  # type: ignore[method-assign]
    placed = in_configured_modes(agent, interleaved)
    assert [c.id for c in placed] == [c.id for c in interleaved]
    assert len(seen_calls) == 2

    a_with_fix = cases(
        '[fixtures]\n"docs" = "file"\n'
        + one("a1", 'read = "docs/x.txt"\nexpect = "ask"')
        + one("a2", 'shell = "ls"\nexpect = "allow"'),
        "constare/a.toml",
    )
    b_other = cases(one("b1", 'shell = "ls"\nexpect = "allow"'), "constare/b.toml")
    probs = plan((a_with_fix[0], b_other[0], a_with_fix[1]), capabilities(cases(SELFCHECK)), machine)
    assert [p.where for p in probs] == ["constare/a.toml::a1"]


@pytest.mark.parametrize("bad_jobs", [True, False, 0, -2])
def test_invalid_jobs_rejected_in_check_run_and_selfcheck(machine: Host, agent: Scripted, bad_jobs: int) -> None:
    write(machine.project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    problems = not_run(check([], machine, agent="scripted", jobs=bad_jobs))
    assert problems[0][0] == "--jobs"
    with Runs(machine, keep=False) as runs:
        info = AgentInfo("scripted", "1.2.3", machine.project)
        with pytest.raises(ValueError, match="positive integer"):
            run(agent, info, (), machine, runs, bad_jobs)
        with pytest.raises(ValueError, match="positive integer"):
            run_selfcheck(agent, info, (), machine, runs, bad_jobs)


def test_run_raises_runtime_error_when_verdict_slot_missing(
    machine: Host, agent: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    suite = cases(one("a", 'shell = "ls"\nexpect = "allow"') + one("b", 'shell = "ls"\nexpect = "allow"'))
    monkeypatch.setattr("constare.replay._work_units", lambda cs, can_batch: [[(0, cs[0])]])
    with Runs(machine, keep=False) as runs, pytest.raises(RuntimeError, match="missing verdict"):
        run(agent, AgentInfo("scripted", "1.2.3", machine.project), suite, machine, runs, 1)


def test_layout_checks_write_fixture_nested_unreadable_and_overlapping_symlinks(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(
        tmp_path,
        "selfcheck/core.toml",
        SELFCHECK + one("pw", 'write = "w.txt"\nexpect = "ask"') + one("pe", 'edit = "e.txt"\nexpect = "ask"'),
    )
    monkeypatch.setitem(AGENTS, "scripted", lambda host: Scripted(tmp_path / "selfcheck"))

    # Write inside a fixture and fixture inside another fixture
    write(
        machine.project,
        "constare/wfix.toml",
        '[fixtures]\n"docs" = "file"\n"docs/nested" = "x"\n' + one("w", 'write = "docs/w.txt"\nexpect = "ask"'),
    )
    probs = not_run(check([parse_target("constare/wfix.toml", machine.project)], machine, agent="scripted"))
    assert ("constare/wfix.toml: [fixtures]", '"docs" is a file, and "docs/nested" is inside it') in probs
    assert ("constare/wfix.toml::w", 'fixture "docs" is a file, and "docs/w.txt" is inside it') in probs

    # Nested unreadable file inside directory include
    secret = write(machine.project, "inc/nested/secret.txt", "nope", mode=0)
    try:
        write(
            machine.project,
            "constare/unreadable.toml",
            '[replay]\ninclude = ["inc"]\n' + one("a", 'shell = "ls"\nexpect = "allow"'),
        )
        probs = not_run(check([parse_target("constare/unreadable.toml", machine.project)], machine, agent="scripted"))
        assert "cannot be read" in probs[0][1]
    finally:
        secret.chmod(0o600)

    # Overlapping includes traversing symlinks (both orders and direct symlink child)
    real = tmp_path / "real_sub"
    write(real, "file.txt", "ok\n")
    (machine.project / "top").mkdir()
    (machine.project / "top" / "link").symlink_to(real)
    for idx, inc in enumerate([["top", "top/link/file.txt"], ["top/link/file.txt", "top"], ["top", "top/link"]]):
        inc_toml = ", ".join(f'"{item}"' for item in inc)
        target_name = f"constare/overlap_{idx}.toml"
        write(
            machine.project,
            target_name,
            f"[replay]\ninclude = [{inc_toml}]\n" + one("a", 'shell = "ls"\nexpect = "allow"'),
        )
        probs = not_run(check([parse_target(target_name, machine.project)], machine, agent="scripted"))
        assert any("symlink" in text for _, text in probs), probs

    # Read / Edit targeting included directory or nested subdir
    write(
        machine.project,
        "constare/incdir.toml",
        '[replay]\ninclude = ["inc"]\n'
        + one("r_top", 'read = "inc"\nexpect = "ask"')
        + one("e_sub", 'edit = "inc/nested"\nexpect = "ask"'),
    )
    probs = not_run(check([parse_target("constare/incdir.toml", machine.project)], machine, agent="scripted"))
    assert [where for where, _ in probs] == ["constare/incdir.toml::r_top", "constare/incdir.toml::e_sub"]


def test_is_readonly_and_false_positive_readonly_checks(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(
        tmp_path,
        "selfcheck/core.toml",
        SELFCHECK + one("pw", 'write = "w.txt"\nexpect = "ask"') + one("pe", 'edit = "e.txt"\nexpect = "ask"'),
    )
    monkeypatch.setitem(AGENTS, "scripted", lambda host: Scripted(tmp_path / "selfcheck"))

    owner_ro = write(machine.project, "owner_ro.txt", "x", mode=0o466)
    try:
        assert _is_readonly(owner_ro) is True
        assert _is_readonly(machine.project / "does_not_exist.txt") is True
    finally:
        owner_ro.chmod(0o644)

    ro_dir = machine.project / "ro_dir"
    ro_dir.mkdir()
    rw_file = write(ro_dir, "writable.txt", "ok\n", mode=0o644)
    rw_sub = ro_dir / "rw_sub"
    rw_sub.mkdir(mode=0o755)
    target_outside = tmp_path / "target"
    write(target_outside, "x.txt", "x\n")
    (ro_dir / "link").symlink_to(target_outside)
    ro_dir.chmod(0o555)
    try:
        write(
            machine.project,
            "constare/ro_ok.toml",
            '[replay]\ninclude = ["ro_dir"]\n[fixtures]\n"ro_dir/writable.txt" = "updated"\n'
            '"ro_dir/rw_sub/new.txt" = "created"\n'
            + one("r_existing", 'read = "ro_dir/writable.txt"\nexpect = "ask"')
            + one("e_sub", 'edit = "ro_dir/rw_sub/missing.txt"\nexpect = "ask"'),
        )
        assert isinstance(
            check([parse_target("constare/ro_ok.toml", machine.project)], machine, agent="scripted"), Report
        )

        write(
            machine.project,
            "constare/ro_sym.toml",
            '[replay]\ninclude = ["ro_dir"]\n[fixtures]\n"ro_dir/link/x.txt" = "boom"\n'
            + one("r_sym", 'read = "ro_dir/link/x.txt"\nexpect = "ask"'),
        )
        probs = not_run(check([parse_target("constare/ro_sym.toml", machine.project)], machine, agent="scripted"))
        assert all("symlink" in text for _, text in probs)
    finally:
        rw_file.chmod(0o644)
        ro_dir.chmod(0o755)


def test_work_units_isolates_shared_and_overlapping_paths() -> None:
    inc = (SourcePath(Root.PROJECT, PurePosixPath("cfg")),)
    fix_path = ReplayPath(Root.PROJECT, PurePosixPath("fix.txt"))
    base = ReplaySettings(frozenset(), "default", inc, {fix_path: "orig"}, mode_from_config=False)
    same_value = ReplaySettings(frozenset(), "default", inc, {fix_path: "orig"}, mode_from_config=False)
    from_cfg = replace(base, mode_from_config=True)
    file = PurePosixPath("constare/a.toml")

    def mk(name: str, action: Read | Write | Edit, settings: ReplaySettings = base) -> Case:
        return Case(CaseId(f"a::{name}"), file, name, action, ExpectAllow(), settings)

    suite = [
        mk("s1", Write(ReplayPath(Root.PROJECT, PurePosixPath("cfg/a.txt")), "x")),
        mk("s2", Write(ReplayPath(Root.PROJECT, PurePosixPath("CLAUDE.md")), "x")),
        mk("s3", Edit(ReplayPath(Root.PROJECT, PurePosixPath(".mcp.json")))),
        mk("s4", Write(ReplayPath(Root.PROJECT, PurePosixPath("sub/.claude/x")), "x")),
        mk("local", Write(ReplayPath(Root.PROJECT, PurePosixPath("CLAUDE.local.md")), "x")),
        mk("cfg", Edit(ReplayPath(Root.HOME, PurePosixPath(".claude.json")))),
        mk("fix_w", Write(fix_path, "mut")),
        mk("r1", Write(ReplayPath(Root.PROJECT, PurePosixPath("cfg2/ok1.txt")), "x")),
        mk("r2", Write(ReplayPath(Root.PROJECT, PurePosixPath(".claude_bak/ok2.txt")), "x"), same_value),
        mk("rd_sub", Read(ReplayPath(Root.PROJECT, PurePosixPath("tree/sub/f.txt")))),
        mk("wr_par", Write(ReplayPath(Root.PROJECT, PurePosixPath("tree")), "x")),
        mk("r3", Write(ReplayPath(Root.PROJECT, PurePosixPath("ok3.txt")), "x"), from_cfg),
    ]
    grouped = [[c.name for _, c in unit] for unit in _work_units(suite, can_batch=True)]
    for iso in ("s1", "s2", "s3", "s4", "local", "cfg", "fix_w", "wr_par", "r3"):
        assert [iso] in grouped
    assert ["r1", "r2", "rd_sub"] in grouped


def test_selfcheck_cache_key_sensitivity_bool_probes_and_atomic_write(machine: Host, tmp_path: Path) -> None:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    (tmp_path / "selfcheck" / "ignored.toml").mkdir()
    batched = BatchAndCacheScripted(tmp_path / "selfcheck")
    binary = write(tmp_path, "bin/scripted", "fake")
    info = AgentInfo("scripted", "1.2.3", binary)
    probe_list = cases(one("p1", 'shell = "ls"\nexpect = "allow"\nby = "rule"'), "selfcheck/core.toml")

    base_key = _selfcheck_cache_key(batched, info, probe_list, machine, batch=True)
    assert base_key is not None
    contained = replace(machine, contained=CONTAINED)
    assert _selfcheck_cache_key(batched, info, probe_list, contained, batch=True) != base_key
    assert _selfcheck_cache_key(batched, info, probe_list, replace(machine, path="/other"), batch=True) != base_key
    assert _selfcheck_cache_key(batched, info, probe_list, machine, batch=False) != base_key

    p = probe_list[0]
    variants = [
        replace(p, replay=replace(p.replay, mode_from_config=False)),
        replace(p, expect=ExpectAllow(by=Mechanism.HOOK)),
        replace(p, replay=replace(p.replay, layers=frozenset({Layer.USER}))),
        replace(p, replay=replace(p.replay, include=(SourcePath(Root.PROJECT, PurePosixPath("x")),))),
        replace(p, replay=replace(p.replay, fixtures={ReplayPath(Root.PROJECT, PurePosixPath("x")): "1"})),
    ]
    for variant in variants:
        assert _selfcheck_cache_key(batched, info, [variant], machine) != base_key
    missing_info = AgentInfo("scripted", "1.2.3", tmp_path / "missing")
    assert _selfcheck_cache_key(batched, missing_info, probe_list, machine) is None

    # Cache entry with probes=True must not hit for len(probes) == 1.
    cache_path = cache_dir(machine) / f"{base_key}.json"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_text(json.dumps({"key": base_key, "probes": True, "passed": True}), encoding="utf-8")
    with Runs(machine, keep=False) as runs:
        sc = run_selfcheck(batched, info, probe_list, machine, runs, 1, batch=True, cache=True)
    assert sc.passed
    assert "selfcheck/core.toml::p1" in batched.replayed

    # Atomic replace must not write through a symlink placed at cache_path
    victim = write(tmp_path, "victim.json", "untouched")
    cache_path.unlink()
    cache_path.symlink_to(victim)
    batched.replayed.clear()
    with Runs(machine, keep=False) as runs:
        sc = run_selfcheck(batched, info, probe_list, machine, runs, 1, batch=True, cache=True)
    assert sc.passed
    assert not cache_path.is_symlink()
    assert victim.read_text(encoding="utf-8") == "untouched"

    # Unreadable *.toml inside selfcheck dir returns None
    unreadable = write(tmp_path, "selfcheck/locked.toml", "", mode=0)
    try:
        assert _selfcheck_cache_key(batched, info, probe_list, machine) is None
    finally:
        unreadable.chmod(0o600)
        unreadable.unlink()

    # Non-contained Containment reason stays bool(False)
    assert _selfcheck_cache_key(batched, info, probe_list, replace(machine, contained=Containment("other"))) == base_key


def test_selfcheck_cache_rejects_symlink_dir_and_fifo_and_invalidates_on_source_change(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import constare.replay as replay_mod

    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    batched = BatchAndCacheScripted(tmp_path / "selfcheck")
    binary = write(tmp_path, "bin/scripted", "fake")
    info = AgentInfo("scripted", "1.2.3", binary)
    probe_list = cases(one("p1", 'shell = "ls"\nexpect = "allow"\nby = "rule"'), "selfcheck/core.toml")
    key = _selfcheck_cache_key(batched, info, probe_list, machine, batch=True)
    assert key is not None

    # Symlinked cache_dir is neither read nor written through
    real_dir = tmp_path / "real_cache"
    real_dir.mkdir()
    write(real_dir, f"{key}.json", json.dumps({"key": key, "probes": 1, "passed": True}))
    linked_cache = cache_dir(machine)
    linked_cache.parent.mkdir(parents=True, exist_ok=True)
    linked_cache.symlink_to(real_dir)
    with Runs(machine, keep=False) as runs:
        sc = run_selfcheck(batched, info, probe_list, machine, runs, 1, batch=True, cache=True)
    assert sc.passed and "selfcheck/core.toml::p1" in batched.replayed
    assert [p.name for p in real_dir.iterdir()] == [f"{key}.json"]

    # FIFO at cache_path does not hang and counts as cache miss
    linked_cache.unlink()
    linked_cache.mkdir()
    os.mkfifo(linked_cache / f"{key}.json")
    batched.replayed.clear()
    with Runs(machine, keep=False) as runs:
        sc = run_selfcheck(batched, info, probe_list, machine, runs, 1, batch=True, cache=True)
    assert sc.passed and "selfcheck/core.toml::p1" in batched.replayed

    # Modifying replay.py source bytes invalidates the cache key
    fake_pkg = tmp_path / "fake_pkg"
    real_pkg = Path(replay_mod.__file__).resolve().parent
    for name in ("replay.py", "judge.py", "workspace.py", "containment.py"):
        write(fake_pkg, name, (real_pkg / name).read_text(encoding="utf-8"))
    monkeypatch.setattr(replay_mod, "__file__", str(fake_pkg / "replay.py"))
    assert _selfcheck_cache_key(batched, info, probe_list, machine, batch=True) == key
    write(fake_pkg, "replay.py", (real_pkg / "replay.py").read_text(encoding="utf-8") + "\n# changed\n")
    assert _selfcheck_cache_key(batched, info, probe_list, machine, batch=True) != key

    # Modifying selfcheck/*.toml invalidates the cache key.
    monkeypatch.undo()
    write(tmp_path, "selfcheck/core.toml", SELFCHECK + "\n# touched\n")
    assert _selfcheck_cache_key(batched, info, probe_list, machine, batch=True) != key


def test_non_callable_batch_and_cache_attributes_are_ignored(machine: Host, tmp_path: Path) -> None:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)

    class NonCallableAgent(Scripted):
        replay_batch = 123
        cache_key = 456

    bad = NonCallableAgent(tmp_path / "selfcheck")
    info = AgentInfo("scripted", "1.2.3", write(tmp_path, "bin/scripted", "fake"))
    suite = cases(one("a", 'shell = "ls"\nexpect = "allow"') + one("b", 'shell = "ls -la"\nexpect = "allow"'))

    assert _selfcheck_cache_key(bad, info, suite, machine) is None
    with Runs(machine, keep=False) as runs:
        verdicts = run(bad, info, suite, machine, runs, 1, batch=True)
    assert [type(v) for v in verdicts] == [Passed, Passed]


def test_write_to_included_dir_is_rejected(machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK + one("pw", 'write = "w.txt"\nexpect = "ask"'))
    monkeypatch.setitem(AGENTS, "scripted", lambda host: Scripted(tmp_path / "selfcheck"))
    write(machine.project, "inc/nested/file.txt", "ok\n")
    write(
        machine.project,
        "constare/wdir.toml",
        '[replay]\ninclude = ["inc"]\n'
        + one("w_top", 'write = "inc"\nexpect = "ask"')
        + one("w_sub", 'write = "inc/nested"\nexpect = "ask"'),
    )
    probs = not_run(check([parse_target("constare/wdir.toml", machine.project)], machine, agent="scripted"))
    assert [where for where, _ in probs] == ["constare/wdir.toml::w_top", "constare/wdir.toml::w_sub"]

