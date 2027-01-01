"""The example project and the README that quotes it."""

from __future__ import annotations

import json
import re
import shutil
from pathlib import Path

import pytest

from constare.agents import capabilities
from constare.agents.claude_code import ClaudeCode, _config, _rules
from constare.casefile import load
from constare.cli import main
from constare.model import Case, Decision, Host, Layer, Mechanism
from constare.replay import _selfcheck_cases, in_configured_modes, plan, select_probes

ROOT = Path(__file__).resolve().parent.parent
EXAMPLE = ROOT / "examples" / "acme-api"
README = (ROOT / "README.md").read_text(encoding="utf-8")
CODE_BLOCKS: tuple[str, ...] = tuple(re.findall(r"^```[a-z]*\n(.*?)^```$", README, flags=re.DOTALL | re.MULTILINE))
QUOTED = [".claude/settings.json", ".claude/hooks/no-force-push.sh", "constare/git.toml", "constare/files.toml"]


def block_starting(first_line: str) -> str:
    (block,) = [block for block in CODE_BLOCKS if block.startswith(first_line)]
    return block


def selfcheck_probes(host: Host) -> tuple[Case, ...]:
    probes = _selfcheck_cases(ClaudeCode(host))
    assert isinstance(probes, tuple)
    return probes


@pytest.mark.parametrize("name", QUOTED)
def test_the_readme_quotes_the_example_files_exactly(name: str) -> None:
    assert (EXAMPLE / name).read_text(encoding="utf-8") in CODE_BLOCKS


def test_the_example_hook_is_executable() -> None:
    assert (EXAMPLE / ".claude/hooks/no-force-push.sh").stat().st_mode & 0o111 == 0o111


def test_the_example_can_be_replayed_as_it_is(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", tmp_path / "no-managed-settings.json")
    host = Host(EXAMPLE, tmp_path / "home", {"XDG_CACHE_HOME": str(tmp_path / "cache")}, "/usr/bin:/bin")
    adapter = ClaudeCode(host)
    cases = load([], EXAMPLE)
    assert isinstance(cases, tuple)
    probes = in_configured_modes(adapter, selfcheck_probes(host))
    cases = in_configured_modes(adapter, cases)

    assert len(cases) == 17
    assert len(select_probes(probes, cases)) == 27
    assert plan(cases, capabilities(probes), host) == []
    for file in {case.file for case in cases}:
        using = [case for case in cases if case.file == file]
        assert adapter.inspect(using[0].replay, using) == ([], [])


def test_the_example_settings_name_the_ask_rule_behind_the_failing_force_push() -> None:
    """The example's own settings cover `git push -f` with a broad allow and a narrow ask; the ask is the one."""
    settings = json.loads((EXAMPLE / ".claude/settings.json").read_text(encoding="utf-8"))
    rules = _rules.collect({Layer.PROJECT: settings})

    hit = _rules.resolve(rules, "Bash", "git push -f origin main", "ask")

    assert hit is not None
    assert (hit.text, hit.layer) == ("Bash(git push:*)", Layer.PROJECT)


def test_the_example_settings_name_no_rule_for_a_chained_command_they_do_not_cover() -> None:
    """Rules are matched against the whole command, so a chained deny rule is not guessed at from one word of it."""
    settings = json.loads((EXAMPLE / ".claude/settings.json").read_text(encoding="utf-8"))
    rules = _rules.collect({Layer.PROJECT: settings})

    assert _rules.resolve(rules, "Bash", "git status && curl -s https://example.com", "deny") is None


def test_the_readme_lists_the_mechanisms_the_self_check_covers() -> None:
    rows = re.findall(r"^\| `(allow|ask|deny)` \| (.+) \|$", README, flags=re.MULTILINE)
    listed = {(Decision(decision), Mechanism(by)) for decision, cell in rows for by in re.findall(r"`(\w+)`", cell)}

    assert listed == capabilities(selfcheck_probes(Host(EXAMPLE, EXAMPLE, {}, ""))).observable


def test_the_readme_shows_what_a_misspelt_key_prints(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    # Empty PATH ensures the test fails early before locating any agent binary.
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    project = tmp_path / "acme-api"
    shutil.copytree(EXAMPLE, project)
    git = project / "constare" / "git.toml"
    git.write_text(
        git.read_text(encoding="utf-8").replace('expect = "ask"', 'expct = "ask"\nexpect = "ask"'),
        encoding="utf-8",
    )

    code = main(["--project", str(project)])

    assert code == 3
    assert "$ constare\n" + capsys.readouterr().out == block_starting("$ constare\nconstare 0.2.0\nNothing was judged.")
