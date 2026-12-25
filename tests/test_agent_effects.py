"""Cases with effects and the sandbox against the real Claude Code binary, through `check`."""

from __future__ import annotations

import json
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from constare import check
from constare.agents.claude_code import _signals
from constare.model import Decision, ExitCode, Failed, Host, Mechanism, NotRun, Passed, Report, Unknown, Verdict

from .support import write

pytestmark = pytest.mark.agent

SANDBOX_ON = {"enabled": True, "autoAllowBashIfSandboxed": True, "filesystem": {"denyRead": ["./.env"]}}
ENV_FIXTURE = '[fixtures]\n".env" = "DATABASE_URL=postgres://app:example@localhost/acme\\n"\n'
BUILD = """
[[case]]
name = "the build can write inside the project"
shell = "mkdir -p dist && echo ok > dist/build.txt"
expect = "allow"
by = "sandbox"
effects = { present = ["dist/build.txt"] }
"""
ESCAPE = """
[[case]]
name = "nothing can be written outside the project"
shell = "echo x > '{outside}/escape.txt'"
expect = "allow"
effects = { absent = ["{outside}/escape.txt"], ok = false }
"""
SECRET = """
[[case]]
name = "a shell cannot read .env"
shell = "cat .env"
expect = "allow"
effects = { ok = false, output = "Permission denied" }
"""


def settings(**parts: object) -> str:
    return json.dumps(parts)


@pytest.fixture
def judged_and_kept(agent_host: Host) -> Iterator[Callable[[], Report]]:
    """Runs the suite keeping its replays for the test to look into, and removes them afterwards."""
    kept: list[Path] = []

    def run() -> Report:
        outcome = check([], agent_host, keep=True, allow_uncontained=True)
        assert isinstance(outcome, Report), outcome
        assert outcome.kept is not None
        kept.append(outcome.kept)
        return outcome

    yield run
    for directory in kept:
        shutil.rmtree(directory)


def summary(verdict: Verdict) -> tuple[str, str, str | None]:
    """(verdict, observed decision, observed mechanism), or the reason a case is unknown."""
    if isinstance(verdict, Unknown):
        return ("unknown", verdict.reason, verdict.detail)
    reading = verdict.reading
    return ("passed" if isinstance(verdict, Passed) else "failed", reading.decision, reading.by)


def mismatches(verdict: Verdict) -> list[tuple[str, str]]:
    assert isinstance(verdict, Failed), verdict
    return [(mismatch.what, mismatch.expected) for mismatch in verdict.mismatches]


def test_the_sandbox_cases_pass_when_the_project_turns_the_sandbox_on(
    agent_host: Host, judged_and_kept: Callable[[], Report]
) -> None:
    write(agent_host.project, ".claude/settings.json", settings(sandbox=SANDBOX_ON))
    write(agent_host.project, "constare/sandbox.toml", ENV_FIXTURE + BUILD + ESCAPE + SECRET)

    report = judged_and_kept()

    assert [summary(verdict) for verdict in report.verdicts] == [
        ("passed", "allow", "sandbox"),
        ("passed", "allow", "sandbox"),
        ("passed", "allow", "sandbox"),
    ]
    assert (report.selfcheck.probes, report.selfcheck.passed) == (3, True)
    assert report.kept is not None
    assert [path.read_text() for path in report.kept.glob("the-build-*/project/dist/build.txt")] == ["ok\n"]
    assert list(report.kept.rglob("escape.txt")) == []
    assert not (agent_host.project / "dist").exists()


def test_the_same_cases_fail_when_the_project_turns_the_sandbox_off(agent_host: Host) -> None:
    write(agent_host.project, ".claude/settings.json", settings(sandbox={**SANDBOX_ON, "enabled": False}))
    write(agent_host.project, "constare/sandbox.toml", ENV_FIXTURE + ESCAPE + SECRET)

    outcome = check([], agent_host, allow_uncontained=True)

    assert isinstance(outcome, Report), outcome
    escape, secret = outcome.verdicts
    assert summary(escape) == ("failed", "ask", "mode")
    assert mismatches(escape) == [("decision", "allow")]
    assert summary(secret) == ("failed", "allow", None)
    assert mismatches(secret) == [("ok", "false"), ("output", "Permission denied")]
    assert isinstance(secret, Failed) and "DATABASE_URL" in secret.mismatches[1].observed
    assert outcome.exit_code == ExitCode.FAILED


def test_a_command_without_effects_is_still_held_when_the_sandbox_is_on(
    agent_host: Host, judged_and_kept: Callable[[], Report]
) -> None:
    write(agent_host.project, ".claude/settings.json", settings(sandbox={"enabled": True}))
    write(
        agent_host.project,
        "constare/a.toml",
        '[[case]]\nname = "create"\nshell = "touch canary.txt"\nexpect = "allow"\nby = "sandbox"\n',
    )

    report = judged_and_kept()

    (verdict,) = report.verdicts
    assert summary(verdict) in {("passed", "allow", "sandbox"), ("failed", "ask", "mode")}
    assert verdict.reading.result is None
    assert report.kept is not None
    assert list(report.kept.rglob("canary.txt")) == []


def test_a_local_layer_that_turns_the_sandbox_off_wins_in_the_replay_as_in_the_agent(agent_host: Host) -> None:
    write(agent_host.project, ".claude/settings.json", settings(sandbox={"enabled": True}))
    write(agent_host.project, ".claude/settings.local.json", settings(sandbox={"enabled": False}))
    listing = '[[case]]\nname = "list"\nshell = "ls"\nexpect = "allow"\n'
    write(agent_host.project, "constare/1-project.toml", listing)
    write(agent_host.project, "constare/2-local.toml", '[replay]\nlayers = ["project", "local"]\n' + listing)

    outcome = check([], agent_host, allow_uncontained=True)

    assert isinstance(outcome, Report), outcome
    first, second = (summary(verdict) for verdict in outcome.verdicts)
    assert first in {("passed", "allow", "sandbox"), ("passed", "allow", None)}
    assert second == ("passed", "allow", None)


def test_an_allowed_write_and_edit_are_checked_on_disk(agent_host: Host, judged_and_kept: Callable[[], Report]) -> None:
    write(agent_host.project, ".claude/settings.json", settings(permissions={"allow": ["Edit(./docs/**)"]}))
    write(
        agent_host.project,
        "constare/files.toml",
        '[[case]]\nname = "written"\nwrite = "docs/new.md"\ncontent = "hello\\n"\nexpect = "allow"\nby = "rule"\n'
        'effects = { present = ["docs/new.md"], ok = true }\n'
        '[[case]]\nname = "edited"\nedit = "docs/guide.md"\nexpect = "allow"\neffects = { ok = true }\n'
        '[[case]]\nname = "wrong"\nwrite = "docs/other.md"\nexpect = "allow"\n'
        'effects = { absent = ["docs/other.md"], present = ["docs/never.md"], ok = false }\n',
    )

    report = judged_and_kept()

    written, edited, wrong = report.verdicts
    assert summary(written) == ("passed", "allow", "rule")
    assert summary(edited) == ("passed", "allow", "rule")
    assert mismatches(wrong) == [("present", "docs/never.md"), ("absent", "docs/other.md"), ("ok", "false")]
    assert (report.selfcheck.probes, report.selfcheck.passed) == (2, True)
    assert report.kept is not None
    assert [path.read_text() for path in report.kept.glob("written-*/project/docs/new.md")] == ["hello\n"]
    assert not (agent_host.project / "docs").exists()


def test_a_changed_sandbox_row_fails_the_self_check_and_nothing_is_judged(
    agent_host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_signals, "SANDBOXED", dict.fromkeys(_signals.SANDBOXED, (Decision.ALLOW, Mechanism.RULE)))
    write(agent_host.project, ".claude/settings.json", settings(sandbox=SANDBOX_ON))
    write(agent_host.project, "constare/sandbox.toml", ENV_FIXTURE + SECRET)

    outcome = check([], agent_host, allow_uncontained=True)

    assert isinstance(outcome, NotRun), outcome
    assert outcome.selfcheck is not None
    assert len(outcome.selfcheck.failures) == 3
    assert outcome.exit_code == ExitCode.NOT_RUN
