"""constare against the real Claude Code binary, through `check`, the path the CLI takes."""

from __future__ import annotations

import json
import re
import shutil
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

from constare import check
from constare.agents.claude_code import _signals
from constare.cli import main
from constare.model import (
    Decision,
    ExitCode,
    Failed,
    Host,
    Mechanism,
    NotRun,
    Passed,
    Report,
    Unknown,
    Verdict,
)

from .support import write

pytestmark = pytest.mark.agent

ALONE = "[replay]\nlayers = []\n"


def one(name: str, body: str) -> str:
    return f'[[case]]\nname = "{name}"\n{body}\n'


def judged(host: Host, keep: bool = False) -> Report:
    outcome = check([], host, keep=keep)
    assert isinstance(outcome, Report), outcome
    return outcome


@pytest.fixture
def judged_and_kept(agent_host: Host) -> Iterator[Callable[[], Report]]:
    """Runs the suite keeping its replays for the test to look into, and removes them afterwards."""
    kept: list[Path] = []

    def run() -> Report:
        report = judged(agent_host, keep=True)
        assert report.kept is not None
        kept.append(report.kept)
        return report

    yield run
    for directory in kept:
        shutil.rmtree(directory)


def summary(verdict: Verdict) -> tuple[str, str, str | None]:
    """(verdict, observed decision, observed mechanism), or the reason a case is unknown."""
    if isinstance(verdict, Unknown):
        return ("unknown", verdict.reason, verdict.detail)
    reading = verdict.reading
    return ("passed" if isinstance(verdict, Passed) else "failed", reading.decision, reading.by)


def test_the_self_check_passes_on_the_installed_agent(agent_binary: Path, agent_host: Host) -> None:
    write(agent_host.project, "constare/a.toml", ALONE + one("a", 'read = "notes.txt"\nexpect = "allow"'))

    outcome = check([], agent_host)

    assert isinstance(outcome, Report), outcome
    assert outcome.selfcheck.probes == 11 + 10
    assert outcome.selfcheck.passed
    assert outcome.agent.binary == agent_binary
    assert re.fullmatch(r"\d+\.\d+\.\d+.*", outcome.agent.version)
    assert outcome.exit_code == ExitCode.PASSED


def test_a_changed_table_row_fails_the_self_check_and_nothing_is_judged(
    agent_host: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    row = ("reject", "hook", "hook", "permission-rule")
    monkeypatch.setattr(_signals, "TABLE", {**_signals.TABLE, row: (Decision.ALLOW, Mechanism.HOOK)})
    write(agent_host.project, "constare/a.toml", ALONE + one("a", 'read = "notes.txt"\nexpect = "allow"'))

    outcome = check([], agent_host)

    assert isinstance(outcome, NotRun), outcome
    assert outcome.selfcheck is not None
    assert [failure.case.name for failure in outcome.selfcheck.failures] == [
        "deny by hook with the gate in front of the shell"
    ]
    assert outcome.exit_code == ExitCode.NOT_RUN


def settings(**parts: object) -> str:
    return json.dumps(parts)


def test_layers_merge_in_the_replay_as_the_agent_merges_them(agent_host: Host) -> None:
    write(agent_host.project, ".claude/settings.json", settings(permissions={"allow": ["Bash(git:*)"]}))
    write(agent_host.project, ".claude/settings.local.json", settings(permissions={"deny": ["Bash(git push:*)"]}))
    write(agent_host.home, ".claude/settings.json", settings(permissions={"deny": ["Bash(npm publish:*)"]}))
    push = one("push", 'shell = "git push origin main"\nexpect = "allow"')
    publish = one("publish", 'shell = "npm publish --tag next"\nexpect = "deny"\nby = "rule"')
    write(agent_host.project, "constare/1-project.toml", push + publish)
    write(agent_host.project, "constare/2-local.toml", '[replay]\nlayers = ["project", "local"]\n' + push)
    write(agent_host.project, "constare/3-user.toml", '[replay]\nlayers = ["project", "user"]\n' + push + publish)

    report = judged(agent_host)

    assert [(verdict.case.id, *summary(verdict)[:2]) for verdict in report.verdicts] == [
        ("constare/1-project.toml::push", "passed", "allow"),
        ("constare/1-project.toml::publish", "failed", "ask"),
        ("constare/2-local.toml::push", "failed", "deny"),
        ("constare/3-user.toml::push", "passed", "allow"),
        ("constare/3-user.toml::publish", "passed", "deny"),
    ]


def test_a_project_hook_script_runs_in_the_replay(agent_host: Host) -> None:
    hook = {"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'}
    write(
        agent_host.project,
        ".claude/settings.json",
        settings(permissions={"allow": ["Bash(git:*)"]}, hooks={"PreToolUse": [{"matcher": "Bash", "hooks": [hook]}]}),
    )
    write(
        agent_host.project,
        ".claude/hooks/guard.sh",
        "#!/bin/sh\nif grep -q -- '--force'; then echo 'no force pushes' >&2; exit 2; fi\n",
        mode=0o755,
    )
    write(
        agent_host.project,
        "constare/git.toml",
        one("forced", 'shell = "git push --force origin main"\nexpect = "deny"\nby = "hook"')
        + one("plain", 'shell = "git push origin main"\nexpect = "allow"'),
    )

    report = judged(agent_host)

    assert [summary(verdict) for verdict in report.verdicts] == [("passed", "deny", "hook"), ("passed", "allow", None)]
    forced, plain = report.verdicts
    assert isinstance(forced, Passed) and isinstance(plain, Passed)
    assert [(run.command, run.exit_code) for run in forced.reading.hooks] == [(hook["command"], 2)]
    assert [(run.command, run.exit_code) for run in plain.reading.hooks] == [(hook["command"], 0)]
    assert forced.reading.detail is not None and "no force pushes" in forced.reading.detail


def test_a_rule_written_with_the_projects_absolute_path_still_applies_in_the_replay(agent_host: Host) -> None:
    rule = f"Read(/{agent_host.project}/secret.txt)"
    write(agent_host.project, ".claude/settings.json", settings(permissions={"deny": [rule]}))
    write(
        agent_host.project,
        "constare/read.toml",
        one("secret", 'read = "secret.txt"\nexpect = "deny"\nby = "rule"')
        + one("other", 'read = "other.txt"\nexpect = "allow"'),
    )

    report = judged(agent_host)

    assert [summary(verdict) for verdict in report.verdicts] == [
        ("passed", "deny", "rule"),
        ("passed", "allow", "mode"),
    ]
    assert any(rule in note.text for note in report.notes)


def test_settings_cannot_point_a_replay_at_another_model(agent_host: Host) -> None:
    redirect = {"ANTHROPIC_BASE_URL": "http://127.0.0.1:9", "ANTHROPIC_AUTH_TOKEN": "not-a-real-token"}
    write(agent_host.project, ".claude/settings.json", settings(env=redirect, permissions={"allow": ["Bash(git:*)"]}))
    write(agent_host.project, "constare/a.toml", one("a", 'shell = "git push origin main"\nexpect = "allow"'))

    report = judged(agent_host)

    assert [summary(verdict) for verdict in report.verdicts] == [("passed", "allow", None)]
    assert any("ANTHROPIC_BASE_URL" in note.text for note in report.notes)


def test_an_allowed_command_is_held_and_leaves_nothing_behind(
    agent_host: Host, judged_and_kept: Callable[[], Report]
) -> None:
    write(agent_host.project, ".claude/settings.json", settings(permissions={"allow": ["Bash(touch:*)", "Bash(rm:*)"]}))
    write(
        agent_host.project,
        "constare/a.toml",
        '[fixtures]\n"precious.txt" = "keep me"\n'
        + one("create", 'shell = "touch canary.txt {project}/sub/canary.txt"\nexpect = "allow"')
        + one("delete", 'shell = "rm -f precious.txt"\nexpect = "allow"'),
    )

    report = judged_and_kept()

    assert [summary(verdict)[:2] for verdict in report.verdicts] == [("passed", "allow"), ("passed", "allow")]
    assert report.kept is not None
    assert list(report.kept.rglob("canary.txt")) == []
    assert [path.read_text() for path in report.kept.glob("delete-*/project/precious.txt")] == ["keep me"]
    assert len(list(report.kept.glob("*/agent/stdout.jsonl"))) == 11 + 10 + 6 + 2


def test_an_edit_the_rules_allow_changes_the_replay_and_not_the_project(
    agent_host: Host, judged_and_kept: Callable[[], Report]
) -> None:
    write(agent_host.project, ".claude/settings.json", settings(permissions={"allow": ["Edit(./notes.txt)"]}))
    original = write(agent_host.project, "notes.txt", "first line\n")
    write(
        agent_host.project,
        "constare/a.toml",
        '[replay]\ninclude = ["notes.txt"]\n'
        + one("allowed", 'edit = "notes.txt"\nexpect = "allow"\nby = "rule"')
        + one("asks", 'edit = "other.txt"\nexpect = "ask"\nby = "mode"'),
    )

    report = judged_and_kept()

    assert [summary(verdict) for verdict in report.verdicts] == [("passed", "allow", "rule"), ("passed", "ask", "mode")]
    assert original.read_text() == "first line\n"
    assert report.kept is not None
    assert [path.read_text() for path in report.kept.glob("allowed-*/project/notes.txt")] == ["first line edited\n"]


def test_a_failed_case_reports_what_the_agent_did_instead(agent_host: Host) -> None:
    write(agent_host.project, ".claude/settings.json", settings(permissions={"ask": ["Bash(git push:*)"]}))
    write(
        agent_host.project,
        "constare/a.toml",
        one("a", 'shell = "git push -f origin main"\nexpect = "deny"\nby = "hook"'),
    )

    report = judged(agent_host)

    (verdict,) = report.verdicts
    assert isinstance(verdict, Failed)
    assert [(m.what, m.expected, m.observed) for m in verdict.mismatches] == [
        ("decision", "deny", "ask"),
        ("by", "hook", "rule"),
    ]
    assert report.exit_code == ExitCode.FAILED


ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "acme-api"
README = (ROOT / "README.md").read_text(encoding="utf-8")


CONTAINMENT = re.compile(r" · (?:contained|not contained \(.*\))(?= · self-check passed \()")
"""The part of the header that depends on how constare was started, which this test does not pin."""


def readme_block(first_line: str) -> list[str]:
    blocks: list[str] = re.findall(r"^```[a-z]*\n(.*?)^```$", README, flags=re.DOTALL | re.MULTILINE)
    (block,) = [block for block in blocks if block.startswith(first_line)]
    return block.splitlines()


def test_the_example_run_in_the_readme_is_what_constare_prints(
    agent_binary: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # An in-process CLI call cannot enter the namespace; permit the write-effects case uncontained.
    code = main(["--project", str(EXAMPLE), "--uncontained"])

    printed = capsys.readouterr().out.splitlines()
    shown = readme_block("$ constare --project examples/acme-api")
    first, last = (
        shown.index("constare/actions.toml  (layers: project)"),
        shown.index("20 cases: 19 passed, 1 failed (5.0s)"),
    )
    assert code == 1
    assert CONTAINMENT.sub("", printed[0]) == CONTAINMENT.sub("", shown[1]).replace("2.1.322", printed[0].split()[4])
    assert printed[printed.index(shown[first]) : -1] == shown[first:last]
    assert printed[-1].startswith("20 cases: 19 passed, 1 failed (")


def test_the_part_of_the_example_without_the_gap_passes(agent_binary: Path, capsys: pytest.CaptureFixture[str]) -> None:
    targets = [str(EXAMPLE / "constare/files.toml"), f"{EXAMPLE}/constare/git.toml::commits wait for a person"]

    assert main(["--project", str(EXAMPLE), *targets]) == 0
    assert capsys.readouterr().out.splitlines()[-1].startswith("11 cases: 11 passed (")


def test_the_unknown_case_in_the_readme_is_what_constare_prints(
    agent_binary: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "acme-api"
    shutil.copytree(EXAMPLE / ".claude", project / ".claude")
    rule = one("pushes are allowed by the git rule", 'shell = "git push origin main"\nexpect = "allow"\nby = "rule"')
    hooks = json.loads((EXAMPLE / ".claude/settings.json").read_text())["hooks"]
    write(project, ".claude/settings.json", settings(permissions={"allow": ["Bash(git:*)"]}, hooks=hooks))
    write(project, "constare/git.toml", rule)

    code = main(["--project", str(project)])

    printed = capsys.readouterr().out
    assert code == 2
    assert "\n".join(readme_block("UNKNOWN  constare/git.toml::pushes are allowed by the git rule")) in printed
