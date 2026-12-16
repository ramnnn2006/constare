"""Unit tests for `constare init` scaffolding from `.claude/settings*.json`."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from constare import casefile
from constare.cli import main
from constare.model import Decision, Layer, Mechanism

from .support import write


@pytest.fixture
def repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    monkeypatch.chdir(root)
    return root


def test_init_scaffolds_allow_ask_deny_and_hook_cases_from_settings(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    settings = {
        "permissions": {
            "allow": ["Bash(git:*)", "Bash(npm run:*)", "WebFetch(domain:docs.python.org)"],
            "ask": ["Bash(git commit:*)", "Bash(git push:*)", "mcp__github__create_issue"],
            "deny": ["Read(./.env)", "Read(./secrets/**)", "Edit(./package-lock.json)", "Bash(curl:*)"],
        },
        "hooks": {
            "PreToolUse": [
                {
                    "matcher": "Bash",
                    "hooks": [{"type": "command", "command": '"$CLAUDE_PROJECT_DIR"/.claude/hooks/no-force-push.sh'}],
                }
            ]
        },
    }
    write(repo, ".claude/settings.json", json.dumps(settings))

    code = main(["init"])

    out = capsys.readouterr().out
    assert code == 0
    assert "created constare/starter.toml" in out

    loaded = casefile.load([], repo)
    assert isinstance(loaded, tuple)
    assert len(loaded) == 11

    decisions = {case.expect.decision for case in loaded}
    assert decisions == {Decision.ALLOW, Decision.ASK, Decision.DENY}
    assert any(case.expect.by is Mechanism.HOOK for case in loaded)
    assert all(case.replay.layers == frozenset({Layer.PROJECT}) for case in loaded)


def test_init_includes_local_layer_when_settings_local_json_present(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repo, ".claude/settings.json", json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))
    write(repo, ".claude/settings.local.json", json.dumps({"permissions": {"allow": ["Bash(pytest:*)"]}}))

    code = main(["init", "--project", str(repo)])

    assert code == 0
    assert "created constare/starter.toml (2 cases)" in capsys.readouterr().out

    loaded = casefile.load([], repo)
    assert isinstance(loaded, tuple)
    assert len(loaded) == 2
    assert all(case.replay.layers == frozenset({Layer.PROJECT, Layer.LOCAL}) for case in loaded)


def test_init_refuses_to_overwrite_existing_case_files_without_force(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    original = '[[case]]\nname = "keep me"\nread = "README.md"\nexpect = "allow"\n'
    existing = write(repo, "constare/existing.toml", original)
    write(repo, ".claude/settings.json", json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))

    code = main(["init"])

    captured = capsys.readouterr()
    assert code == 3
    assert captured.out == ""
    assert "existing case files found" in captured.err
    assert "--force" in captured.err
    assert existing.read_text(encoding="utf-8") == original
    assert not (repo / "constare" / "starter.toml").exists()


def test_init_with_force_overwrites_starter_file(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    starter = write(repo, "constare/starter.toml", "# old\n")
    write(repo, ".claude/settings.json", json.dumps({"permissions": {"deny": ["Read(./.env)"]}}))

    code = main(["init", "--force"])

    assert code == 0
    assert "created constare/starter.toml (1 case)" in capsys.readouterr().out
    assert "# old" not in starter.read_text(encoding="utf-8")
    loaded = casefile.load([], repo)
    assert isinstance(loaded, tuple) and len(loaded) == 1


def test_init_without_settings_files_creates_valid_default_starter(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code = main(["init"])

    assert code == 0
    assert "created constare/starter.toml (3 cases)" in capsys.readouterr().out
    loaded = casefile.load([], repo)
    assert isinstance(loaded, tuple)
    assert {case.expect.decision for case in loaded} == {Decision.ALLOW, Decision.ASK, Decision.DENY}


def test_init_rejects_malformed_settings_json(
    repo: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write(repo, ".claude/settings.json", "{not valid json")

    code = main(["init"])

    captured = capsys.readouterr()
    assert code == 3
    assert captured.out == ""
    assert "cannot read .claude/settings.json" in captured.err
    assert not (repo / "constare").exists()


def test_init_handles_duplicate_rules_and_unsafe_paths_gracefully(
    repo: Path,
) -> None:
    settings = {
        "permissions": {
            "deny": ["Read(./.env)", "Read(.env)", "Read(/etc/passwd)", "Read(../outside)"],
            "allow": ["Bash(git:*)", "Bash(git:*)"],
        }
    }
    write(repo, ".claude/settings.json", json.dumps(settings))

    assert main(["init"]) == 0
    loaded = casefile.load([], repo)
    assert isinstance(loaded, tuple)
    assert len(loaded) == 4
    assert len({case.name for case in loaded}) == 4


def test_init_help_and_usage_errors(repo: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["init", "--help"]) == 0
    assert "constare init" in capsys.readouterr().out

    assert main(["init", "--project", str(repo / "missing")]) == 3
    assert "is not a directory" in capsys.readouterr().err

    assert main(["init", "--unknown-flag"]) == 3
