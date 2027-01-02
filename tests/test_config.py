"""How the developer's Claude Code configuration gets into a replay, and what stops a replay."""

from __future__ import annotations

import json
import os
import signal
import stat
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from constare.agents.claude_code import _config
from constare.agents.claude_code._config import (
    configured_mode,
    inspect,
    install,
    map_paths,
    neutralise,
    read_replay_config,
    user_config_dir,
)
from constare.model import Host, Layer, Note, Problem
from constare.workspace import Runs, Workspace, furnish

from .support import case, cases, host, write

HOOK = '"$CLAUDE_PROJECT_DIR"/.claude/hooks/guard.sh'


def settings(**parts: Any) -> str:
    return json.dumps(parts)


def literal(text: str) -> str:
    """A TOML string holding `text` exactly."""
    return f"'''{text}'''"


def hooks(*commands: str, event: str = "PreToolUse", kind: str = "command") -> dict[str, Any]:
    return {event: [{"matcher": "Bash", "hooks": [{"type": kind, "command": command} for command in commands]}]}


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    return host(tmp_path)


@pytest.fixture
def ws(machine: Host) -> Iterator[Workspace]:
    with Runs(machine, keep=False) as runs:
        yield runs.new("config")


@pytest.fixture(autouse=True)
def no_managed_settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", tmp_path / "no-managed-settings.json")


def tree(root: Path) -> list[str]:
    return sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())


def loaded(path: Path) -> Any:
    return json.loads(path.read_text())


def a_project(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(permissions={"allow": ["Bash(git:*)"]}, hooks=hooks(HOOK)))
    write(machine.project, ".claude/settings.local.json", settings(permissions={"deny": ["Bash(curl:*)"]}))
    write(machine.project, ".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    write(machine.project, ".claude/commands/review.md", "review\n")
    write(machine.project, ".claude/worktrees/feature/big.bin", "agent state\n")
    write(machine.project, "src/app.py", "print('app')\n")
    write(machine.home, ".claude/settings.json", settings(permissions={"allow": ["Bash(ls:*)"]}))
    write(machine.home, ".claude/hooks/user-guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    write(machine.home, ".claude/.credentials.json", '{"token": "secret"}')
    write(machine.home, ".claude/projects/session.jsonl", "history\n")


def test_the_project_layer_copies_the_config_directory_without_local_settings_or_agent_state(
    machine: Host, ws: Workspace
) -> None:
    a_project(machine)

    install(ws, machine, frozenset({Layer.PROJECT}))

    assert tree(ws.project) == [".claude/commands/review.md", ".claude/hooks/guard.sh", ".claude/settings.json"]
    assert stat.S_IMODE((ws.project / ".claude/hooks/guard.sh").stat().st_mode) == 0o755
    assert tree(ws.home) == [".claude/.claude.json"]


def test_the_local_layer_adds_only_the_local_settings(machine: Host, ws: Workspace) -> None:
    a_project(machine)

    install(ws, machine, frozenset({Layer.LOCAL}))

    assert tree(ws.project) == [".claude/settings.local.json"]
    assert loaded(ws.project / ".claude/settings.local.json") == {"permissions": {"deny": ["Bash(curl:*)"]}}


def test_the_user_layer_copies_settings_and_hooks_and_leaves_credentials_behind(machine: Host, ws: Workspace) -> None:
    a_project(machine)

    install(ws, machine, frozenset({Layer.USER}))

    assert tree(ws.home) == [".claude/.claude.json", ".claude/hooks/user-guard.sh", ".claude/settings.json"]
    assert tree(ws.project) == []


def test_the_user_layer_follows_a_configured_config_directory(tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere"
    machine = host(tmp_path, env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "CLAUDE_CONFIG_DIR": str(elsewhere)})
    write(elsewhere, "settings.json", settings(permissions={"deny": ["Bash(rm:*)"]}))
    write(machine.home, ".claude/settings.json", settings(permissions={"allow": ["Bash(ls:*)"]}))

    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        install(ws, machine, frozenset({Layer.USER}))

        assert loaded(ws.home / ".claude/settings.json") == {"permissions": {"deny": ["Bash(rm:*)"]}}


def test_without_layers_only_the_trust_entry_is_written(machine: Host, ws: Workspace) -> None:
    a_project(machine)

    install(ws, machine, frozenset())

    assert tree(ws.root) == ["home/.claude/.claude.json"]
    assert loaded(ws.home / ".claude/.claude.json") == {
        "projects": {str(ws.project.resolve()): {"hasTrustDialogAccepted": True}}
    }


def test_all_layers_sit_side_by_side_for_the_agent_to_merge(machine: Host, ws: Workspace) -> None:
    a_project(machine)

    install(ws, machine, frozenset(Layer))

    assert loaded(ws.project / ".claude/settings.json")["permissions"] == {"allow": ["Bash(git:*)"]}
    assert loaded(ws.project / ".claude/settings.local.json")["permissions"] == {"deny": ["Bash(curl:*)"]}
    assert loaded(ws.home / ".claude/settings.json")["permissions"] == {"allow": ["Bash(ls:*)"]}


def test_a_layer_that_does_not_exist_installs_nothing(machine: Host, ws: Workspace) -> None:
    install(ws, machine, frozenset(Layer))

    assert tree(ws.root) == ["home/.claude/.claude.json"]


def test_rule_paths_into_the_project_or_home_point_into_the_replay(machine: Host, ws: Workspace) -> None:
    project, home = machine.project, machine.home
    write(
        project,
        ".claude/settings.json",
        settings(
            permissions={
                "deny": [
                    f"Read(/{project}/secrets/**)",
                    f"Read(/{home}/.ssh/**)",
                    "Read(./.env)",
                    f"Read(/{project}-old/x)",
                ],
                "additionalDirectories": [f"{home}/shared"],
            },
            sandbox={"filesystem": {"denyRead": [f"{project}/.env", "/etc/shadow"]}},
            hooks=hooks(f"{project}/scripts/guard.sh"),
        ),
    )

    install(ws, machine, frozenset({Layer.PROJECT}))

    installed = loaded(ws.project / ".claude/settings.json")
    assert installed["permissions"] == {
        "deny": [
            f"Read(/{ws.project}/secrets/**)",
            f"Read(/{ws.home}/.ssh/**)",
            "Read(./.env)",
            f"Read(/{project}-old/x)",
        ],
        "additionalDirectories": [f"{ws.home}/shared"],
    }
    assert installed["sandbox"] == {"filesystem": {"denyRead": [f"{ws.project}/.env", "/etc/shadow"]}}
    assert installed["hooks"] == hooks(f"{project}/scripts/guard.sh")


def test_a_project_inside_the_home_maps_to_the_replay_project_even_when_replays_live_under_the_home(
    tmp_path: Path,
) -> None:
    home = tmp_path / "home"
    project = home / "src" / "acme"
    project.mkdir(parents=True)
    machine = Host(project, home, {"XDG_CACHE_HOME": str(home / ".cache")}, "/usr/bin:/bin")

    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        mapped, pairs = map_paths({"permissions": {"deny": [f"Read(/{project}/a)", f"Read(/{home}/b)"]}}, machine, ws)

    assert mapped == {"permissions": {"deny": [f"Read(/{ws.project}/a)", f"Read(/{ws.home}/b)"]}}
    assert pairs == [(f"Read(/{project}/a)", f"Read(/{ws.project}/a)"), (f"Read(/{home}/b)", f"Read(/{ws.home}/b)")]


def test_settings_without_machine_paths_are_copied_byte_for_byte(machine: Host, ws: Workspace) -> None:
    text = '{"permissions":   {"allow": ["Bash(git:*)"]}}\n'
    write(machine.project, ".claude/settings.json", text)

    install(ws, machine, frozenset({Layer.PROJECT}))

    assert (ws.project / ".claude/settings.json").read_text() == text


ONE_CASE = '[[case]]\nname = "probe"\nshell = "git status"\nexpect = "allow"\n'


def inspected(machine: Host, text: str = ONE_CASE) -> tuple[list[Problem], list[Note]]:
    parsed = cases(text)
    return inspect(machine, parsed[0].replay, parsed)


def test_a_project_whose_hooks_live_in_its_config_directory_can_be_replayed(machine: Host) -> None:
    a_project(machine)

    assert inspected(machine) == ([], [])


def test_a_selected_layer_without_a_file_is_noted(machine: Host) -> None:
    problems, notes = inspected(machine, '[replay]\nlayers = ["project", "local", "user"]\n' + ONE_CASE)

    assert problems == []
    assert [note.file for note in notes] == ["constare/cases.toml"] * 3
    assert [note.text.split(":")[0] for note in notes] == [
        "project layer is empty",
        "local layer is empty",
        "user layer is empty",
    ]
    assert ".claude/settings.local.json" in notes[1].text


@pytest.mark.parametrize(
    ("command", "include"),
    [
        ("python3 scripts/guard.py", "scripts/guard.py"),
        ('python3 "$CLAUDE_PROJECT_DIR"/scripts/guard.py --strict', "scripts/guard.py"),
        ("${CLAUDE_PROJECT_DIR}/scripts/guard.py", "scripts/guard.py"),
        ("~/bin/guard", "~/bin/guard"),
        ("$HOME/bin/guard", "~/bin/guard"),
        ("~/.claude/hooks/user-guard.sh", "~/.claude/hooks/user-guard.sh"),
    ],
)
def test_a_hook_that_needs_a_file_the_replay_lacks_stops_the_run(machine: Host, command: str, include: str) -> None:
    a_project(machine)
    write(machine.project, "scripts/guard.py", "print('guard')\n")
    write(machine.home, "bin/guard", "#!/bin/sh\n")
    write(machine.project, ".claude/settings.json", settings(hooks=hooks(command)))

    problems, _ = inspected(machine)

    assert [problem.where for problem in problems] == ["constare/cases.toml"]
    assert f'add "{include}" to include' in problems[0].text
    assert inspected(machine, f"[replay]\ninclude = [{json.dumps(include)}]\n" + ONE_CASE)[0] == []


def test_an_included_directory_covers_the_files_inside_it(machine: Host) -> None:
    write(machine.project, "scripts/guard.py", "print('guard')\n")
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("python3 scripts/guard.py")))

    assert inspected(machine, '[replay]\ninclude = ["scripts"]\n' + ONE_CASE)[0] == []


def test_a_user_hook_is_present_once_the_user_layer_is_selected(machine: Host) -> None:
    a_project(machine)
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("~/.claude/hooks/user-guard.sh")))

    assert len(inspected(machine)[0]) == 1
    assert inspected(machine, '[replay]\nlayers = ["project", "user"]\n' + ONE_CASE)[0] == []


def test_a_hook_file_missing_on_the_machine_too_is_not_a_problem(machine: Host) -> None:
    write(
        machine.project,
        ".claude/settings.json",
        settings(hooks=hooks("python3 scripts/missing.py", "grep -q -- --force")),
    )

    assert inspected(machine)[0] == []


def test_a_hook_that_names_a_system_file_is_not_a_problem(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("/bin/sh -c 'exit 0'", "cat /etc/hostname")))

    assert inspected(machine)[0] == []


def test_a_settings_fixture_that_is_not_json_stops_the_run(machine: Host) -> None:
    text = (
        "[replay]\nlayers = []\n[fixtures]\n"
        '".claude/settings.json" = "{not json"\n' + ONE_CASE
    )

    problems, _ = inspected(machine, text)

    assert len(problems) == 1
    assert "not a JSON object" in problems[0].text


def test_a_hook_file_provided_as_a_fixture_is_present(machine: Host) -> None:
    write(machine.project, "scripts/guard.py", "print('the real one')\n")
    text = (
        "[replay]\nlayers = []\n[fixtures]\n"
        f'".claude/settings.json" = {literal(settings(hooks=hooks("python3 scripts/guard.py")))}\n'
        '"scripts/guard.py" = "print(\'a stand-in\')\\n"\n' + ONE_CASE
    )

    assert inspected(machine, text)[0] == []
    assert len(inspected(machine, text.replace('"scripts/guard.py" = ', '"scripts/other.py" = '))[0]) == 1


@pytest.mark.parametrize("event", ["PreToolUse", "PermissionRequest"])
def test_a_deciding_hook_that_would_call_the_model_stops_the_run(machine: Host, event: str) -> None:
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("is this safe?", event=event, kind="prompt")))

    problems, _ = inspected(machine)

    assert len(problems) == 1
    assert event in problems[0].text and "prompt" in problems[0].text


def test_a_prompt_hook_on_an_event_that_decides_nothing_is_fine(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("summarise", event="Stop", kind="prompt")))

    assert inspected(machine)[0] == []


@pytest.mark.parametrize("text", ["{not json", "[]", '"settings"'])
def test_settings_that_are_not_a_json_object_stop_the_run(machine: Host, text: str) -> None:
    write(machine.project, ".claude/settings.json", text)

    problems, _ = inspected(machine)

    assert len(problems) == 1
    assert ".claude/settings.json" in problems[0].text


def inspected_from(
    source: str, text: str, machine: Host, monkeypatch: pytest.MonkeyPatch
) -> tuple[str, list[Problem], list[Note]]:
    """Inspect `text` as the settings of one source; also return the name a problem gives that source."""
    if source == "fixture":
        fixture = f'[replay]\nlayers = []\n[fixtures]\n".claude/settings.json" = {literal(text)}\n'
        return 'the fixture ".claude/settings.json"', *inspected(machine, fixture + ONE_CASE)
    if source == "managed":
        managed = write(machine.project.parent, "managed-settings.json", text)
        monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)
        return str(managed), *inspected(machine, "[replay]\nlayers = []\n" + ONE_CASE)
    root, rel, shown = {
        "project": (machine.project, ".claude/settings.json", ".claude/settings.json"),
        "local": (machine.project, ".claude/settings.local.json", ".claude/settings.local.json"),
        "user": (machine.home, ".claude/settings.json", "~/.claude/settings.json"),
    }[source]
    write(root, rel, text)
    return shown, *inspected(machine, f'[replay]\nlayers = ["{source}"]\n' + ONE_CASE)


SETTINGS_SOURCES = ["project", "local", "user", "fixture", "managed"]


@pytest.mark.parametrize("source", SETTINGS_SOURCES)
@pytest.mark.parametrize(
    ("text", "key", "wanted"),
    [
        ('{"permissions": []}', "permissions", "a JSON object"),
        ('{"permissions": null}', "permissions", "a JSON object"),
        ('{"permissions": {"allow": [1, 2]}}', "permissions.allow", "a list of strings"),
        ('{"permissions": {"ask": {"Read(a)": true}}}', "permissions.ask", "a list of strings"),
        ('{"permissions": {"deny": "Read(a)"}}', "permissions.deny", "a list of strings"),
        ('{"permissions": {"deny": ["Read(a)", null]}}', "permissions.deny", "a list of strings"),
        ('{"permissions": {"allow": null}}', "permissions.allow", "a list of strings"),
        ('{"hooks": []}', "hooks", "a JSON object"),
        ('{"hooks": null}', "hooks", "a JSON object"),
    ],
)
def test_settings_whose_permissions_or_hooks_have_the_wrong_type_stop_the_run(
    machine: Host, monkeypatch: pytest.MonkeyPatch, source: str, text: str, key: str, wanted: str
) -> None:
    shown, problems, _ = inspected_from(source, text, machine, monkeypatch)

    assert [problem.where for problem in problems] == ["constare/cases.toml"]
    assert problems[0].text.startswith(f"{shown} sets {key} to something other than {wanted},")


def test_every_key_with_the_wrong_type_is_reported(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(permissions={"allow": "Read(a)", "deny": [1]}, hooks=[]))

    problems, _ = inspected(machine)

    assert [problem.text.split(" to ")[0] for problem in problems] == [
        ".claude/settings.json sets permissions.allow",
        ".claude/settings.json sets permissions.deny",
        ".claude/settings.json sets hooks",
    ]


@pytest.mark.parametrize("source", SETTINGS_SOURCES)
@pytest.mark.parametrize(
    "text",
    [
        "{}",
        '{"permissions": {}, "hooks": {}}',
        '{"permissions": {"allow": [], "ask": [], "deny": []}}',
        '{"permissions": {"allow": ["Read(a)"], "ask": ["Read(b)"], "deny": ["Read(c)", "Read(d)"]}}',
        settings(hooks=hooks("exit 0")),
    ],
)
def test_settings_whose_permissions_and_hooks_have_the_right_type_or_are_missing_are_fine(
    machine: Host, monkeypatch: pytest.MonkeyPatch, source: str, text: str
) -> None:
    shown, problems, notes = inspected_from(source, text, machine, monkeypatch)

    assert problems == []
    assert [note.text for note in notes] == (
        [f"managed settings in {shown} also apply to the agent"] if source == "managed" else []
    )


DENY_IS_A_NUMBER = settings(permissions={"deny": 3})


def deny_problem(shown: str) -> str:
    return (f"{shown} sets permissions.deny to something other than a list of strings, "
            "so constare cannot tell which rules apply")


@pytest.mark.parametrize(
    ("include", "shown"),
    [
        (".claude/settings.json", [".claude/settings.json"]),
        (".claude/settings.local.json", [".claude/settings.local.json"]),
        (".claude", [".claude/settings.json", ".claude/settings.local.json"]),
        ("~/.claude/settings.json", ["~/.claude/settings.json"]),
        ("~/.claude", ["~/.claude/settings.json"]),
    ],
)
def test_included_settings_with_the_wrong_type_stop_the_run(machine: Host, include: str, shown: list[str]) -> None:
    write(machine.project, ".claude/settings.json", DENY_IS_A_NUMBER)
    write(machine.project, ".claude/settings.local.json", DENY_IS_A_NUMBER)
    write(machine.home, ".claude/settings.json", DENY_IS_A_NUMBER)

    problems, _ = inspected(machine, f'[replay]\nlayers = []\ninclude = ["{include}"]\n' + ONE_CASE)

    assert [problem.text for problem in problems] == [deny_problem(name) for name in shown]


@pytest.mark.parametrize("text", ["{not json", "[]", '"settings"'])
def test_included_settings_that_are_not_a_json_object_stop_the_run(machine: Host, text: str) -> None:
    write(machine.project, ".claude/settings.json", text)

    problems, _ = inspected(machine, '[replay]\nlayers = []\ninclude = [".claude/settings.json"]\n' + ONE_CASE)

    assert [problem.text for problem in problems] == [
        ".claude/settings.json is not a JSON object, so constare cannot tell what a replay would load from it"
    ]


def test_a_fixture_that_replaces_included_settings_is_checked_instead_of_them(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", DENY_IS_A_NUMBER)
    replay = '[replay]\nlayers = []\ninclude = [".claude/settings.json"]\n'
    fixture = '[fixtures]\n".claude/settings.json" = \'{"permissions": {"deny": ["Read(a)"]}}\'\n'

    problems, _ = inspected(machine, replay + fixture + ONE_CASE)

    assert problems == []


def test_included_settings_that_a_layer_already_loads_are_reported_once(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", DENY_IS_A_NUMBER)

    problems, _ = inspected(
        machine, '[replay]\nlayers = ["project"]\ninclude = [".claude/settings.json"]\n' + ONE_CASE
    )

    assert [problem.text for problem in problems] == [deny_problem(".claude/settings.json")]


def test_included_home_settings_are_checked_when_the_user_layer_lives_elsewhere(tmp_path: Path) -> None:
    """Includes are copied after layers, so the included file is the one the replay loads."""
    elsewhere = tmp_path / "elsewhere"
    machine = host(tmp_path, env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "CLAUDE_CONFIG_DIR": str(elsewhere)})
    write(elsewhere, "settings.json", settings(permissions={"deny": ["Read(a)"]}))
    write(machine.home, ".claude/settings.json", DENY_IS_A_NUMBER)

    problems, _ = inspected(
        machine, '[replay]\nlayers = ["user"]\ninclude = ["~/.claude/settings.json"]\n' + ONE_CASE
    )

    assert [problem.text for problem in problems] == [deny_problem("~/.claude/settings.json")]


def test_an_included_settings_path_that_is_a_pipe_is_not_read(machine: Host) -> None:
    """Reading a pipe with no writer blocks forever; `plan` is what reports it."""
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo not available")
    if not hasattr(signal, "alarm"):
        pytest.skip("signal.alarm not available")
    (machine.project / ".claude").mkdir()
    os.mkfifo(machine.project / ".claude/settings.json")

    def too_slow(signum: int, frame: object) -> None:
        pytest.fail("inspect() blocked reading a pipe")

    previous = signal.signal(signal.SIGALRM, too_slow)
    signal.alarm(5)
    try:
        problems, _ = inspected(machine, '[replay]\nlayers = []\ninclude = [".claude"]\n' + ONE_CASE)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)

    assert problems == []


def test_a_layer_that_is_not_selected_is_not_read(machine: Host) -> None:
    write(machine.project, ".claude/settings.local.json", "{not json")
    write(machine.home, ".claude/settings.json", settings(hooks=hooks("is this safe?", kind="prompt")))

    assert inspected(machine) == (
        [],
        [Note("constare/cases.toml", "project layer is empty: .claude/settings.json not found")],
    )


@pytest.mark.parametrize(
    ("layers", "fixture", "replaced"),
    [
        ('["project"]', ".claude/settings.json", True),
        ('["project"]', ".claude/hooks/guard.sh", True),
        ('["project"]', ".claude/hooks/another.sh", False),
        ('["project"]', ".claude/settings.local.json", False),
        ('["local"]', ".claude/settings.local.json", True),
        ('["local"]', ".claude/settings.json", False),
        ('["user"]', "~/.claude/settings.json", True),
        ('["user"]', "~/.claude/hooks/user-guard.sh", True),
        ("[]", "~/.claude/settings.json", False),
        ("[]", ".claude/settings.json", False),
        ("[]", "~/.claude/.claude.json", True),
        ('["project"]', "notes.txt", False),
    ],
)
def test_a_fixture_cannot_replace_a_file_the_replay_installs(
    machine: Host, layers: str, fixture: str, replaced: bool
) -> None:
    a_project(machine)
    text = f'[replay]\nlayers = {layers}\n[fixtures]\n"{fixture}" = "{{}}"\n' + ONE_CASE

    problems, _ = inspected(machine, text)

    assert [fixture in problem.text for problem in problems] == ([True] if replaced else [])


def test_a_case_whose_command_is_a_hook_command_stops_the_run(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(hooks=hooks("git status")))

    problems, _ = inspected(machine)

    assert [problem.where for problem in problems] == ["constare/cases.toml::probe"]


def test_a_config_directory_too_large_to_copy_stops_the_run(machine: Host, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_config, "MAX_COPY_BYTES", 64)
    write(machine.project, ".claude/settings.json", "{}")
    write(machine.project, ".claude/worktrees/feature/huge.bin", "x" * 1000)
    assert inspected(machine)[0] == []

    write(machine.project, ".claude/assets/large.bin", "x" * 1000)

    assert len(inspected(machine)[0]) == 1


def test_settings_a_replay_does_not_load_are_noted(machine: Host) -> None:
    write(
        machine.project,
        ".claude/settings.json",
        settings(env={"ANTHROPIC_BASE_URL": "https://gateway.example", "DEBUG": "1"}, apiKeyHelper="~/bin/key"),
    )

    problems, notes = inspected(machine)

    assert problems == []
    assert len(notes) == 1
    assert "ANTHROPIC_BASE_URL, DEBUG" in notes[0].text and "apiKeyHelper" in notes[0].text


def test_a_default_mode_the_replay_overrides_is_noted(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(permissions={"defaultMode": "acceptEdits"}))

    _, notes = inspected(machine, '[replay]\nmode = "default"\n' + ONE_CASE)

    assert len(notes) == 1
    assert '"acceptEdits"' in notes[0].text and '"default"' in notes[0].text


def test_a_rule_path_the_replay_rewrites_is_noted(machine: Host) -> None:
    rule = f"Read(/{machine.project}/secrets/**)"
    write(machine.project, ".claude/settings.json", settings(permissions={"deny": [rule, "Read(./.env)"]}))

    _, notes = inspected(machine)

    assert len(notes) == 1
    assert rule in notes[0].text


def test_managed_settings_are_noted_and_stop_the_run_when_they_set_the_connection(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    managed = tmp_path / "managed-settings.json"
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)
    a_project(machine)
    assert inspected(machine) == ([], [])

    managed.write_text(settings(permissions={"deny": ["Bash(curl:*)"]}))
    assert inspected(machine) == (
        [],
        [Note("constare/cases.toml", f"managed settings in {managed} also apply to the agent")],
    )

    managed.write_text(settings(env={"ANTHROPIC_BASE_URL": "https://gateway.example"}))
    assert [str(managed) in problem.text for problem in inspected(machine)[0]] == [True]

    managed.write_text("{not json")
    assert len(inspected(machine)[0]) == 1


def test_the_replay_config_lists_every_command_hook_once(machine: Host, ws: Workspace) -> None:
    write(
        ws.project,
        ".claude/settings.json",
        settings(hooks={**hooks(HOOK, "echo second"), **hooks("echo on stop", event="Stop")}),
    )
    write(ws.project, ".claude/settings.local.json", settings(hooks=hooks(HOOK, "echo local")))
    write(
        ws.home,
        ".claude/settings.json",
        settings(hooks={**hooks("ask the model", kind="prompt"), **hooks("echo user", event="PostToolUse")}),
    )

    assert read_replay_config(ws).hook_commands == (HOOK, "echo second", "echo on stop", "echo local", "echo user")


def test_a_replay_without_settings_has_no_hooks(ws: Workspace) -> None:
    assert read_replay_config(ws).hook_commands == ()


def test_the_replay_config_reads_settings_that_came_as_fixtures(machine: Host, ws: Workspace) -> None:
    probe = case(
        "[replay]\nlayers = []\n[fixtures]\n"
        f'".claude/settings.json" = {literal(settings(hooks=hooks("echo from a fixture")))}\n' + ONE_CASE
    )
    install(ws, machine, probe.replay.layers)
    furnish(ws, probe, machine)

    assert read_replay_config(ws).hook_commands == ("echo from a fixture",)


def test_neutralise_removes_what_could_point_the_agent_at_a_real_model(ws: Workspace) -> None:
    redirect = {
        "env": {"ANTHROPIC_BASE_URL": "https://gateway.example", "ANTHROPIC_AUTH_TOKEN": "t"},
        "apiKeyHelper": "key",
    }
    kept = {"permissions": {"allow": ["Bash(git:*)"]}, "hooks": hooks(HOOK)}
    for root, rel in (
        (ws.project, ".claude/settings.json"),
        (ws.project, ".claude/settings.local.json"),
        (ws.home, ".claude/settings.json"),
    ):
        write(root, rel, settings(**redirect, **kept))

    assert neutralise(ws) is None

    for root, rel in (
        (ws.project, ".claude/settings.json"),
        (ws.project, ".claude/settings.local.json"),
        (ws.home, ".claude/settings.json"),
    ):
        assert loaded(root / rel) == kept


def test_neutralise_leaves_harmless_settings_untouched(ws: Workspace) -> None:
    text = '{"permissions":   {"allow": ["Bash(git:*)"]}}\n'
    write(ws.project, ".claude/settings.json", text)

    assert neutralise(ws) is None
    assert (ws.project / ".claude/settings.json").read_text() == text


def test_a_relative_hook_symlink_is_kept_and_its_target_must_be_in_the_replay(
    machine: Host, ws: Workspace
) -> None:
    write(machine.project, "bin/guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    hook_dir = machine.project / ".claude" / "hooks"
    hook_dir.mkdir(parents=True)
    (hook_dir / "guard.sh").symlink_to("../../bin/guard.sh")
    write(machine.project, ".claude/settings.json", settings(hooks=hooks(HOOK)))

    problems, _ = inspected(machine)
    install(ws, machine, frozenset({Layer.PROJECT}))

    copied = ws.project / ".claude" / "hooks" / "guard.sh"
    assert copied.is_symlink() and copied.readlink() == Path("../../bin/guard.sh")
    assert any("bin/guard.sh" in problem.text for problem in problems)


def test_a_fixture_stored_below_a_hook_path_does_not_count_as_that_file(machine: Host) -> None:
    write(machine.project, "scripts/guard.py", "print(1)\n")
    text = (
        "[replay]\nlayers = []\n[fixtures]\n"
        f'".claude/settings.json" = {literal(settings(hooks=hooks("python3 scripts/guard.py")))}\n'
        '"scripts/guard.py/extra" = "x"\n' + ONE_CASE
    )

    assert len(inspected(machine, text)[0]) == 1


def test_a_symlink_is_not_copied_by_the_size_of_its_target(
    machine: Host, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A symlink counts as the length of its target path, which is long on macOS.
    monkeypatch.setattr(_config, "MAX_COPY_BYTES", 1000)
    write(machine.project, ".claude/settings.json", "{}")
    outside = write(machine.project.parent, "huge.bin", "x" * 5000)
    (machine.project / ".claude" / "big.bin").symlink_to(outside)

    assert inspected(machine)[0] == []
    install(ws, machine, frozenset({Layer.PROJECT}))

    assert (ws.project / ".claude" / "big.bin").is_symlink()


def test_a_fifo_in_the_config_directory_stops_the_run_before_copying(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", "{}")
    os.mkfifo(machine.project / ".claude" / "pipe")

    problems, _ = inspected(machine)

    assert any("pipe" in problem.text for problem in problems)


def test_a_dangling_user_hook_symlink_is_copied_rather_than_raising(machine: Host, ws: Workspace) -> None:
    write(machine.home, ".claude/settings.json", "{}")
    hooks = machine.home / ".claude" / "hooks"
    hooks.mkdir(parents=True)
    (hooks / "user-guard.sh").symlink_to("/no/such/user-guard.sh")

    install(ws, machine, frozenset({Layer.USER}))

    copied = ws.home / ".claude" / "hooks" / "user-guard.sh"
    assert copied.is_symlink() and os.readlink(copied) == "/no/such/user-guard.sh"


def test_neutralise_refuses_settings_it_cannot_read(ws: Workspace) -> None:
    write(ws.home, ".claude/settings.json", '{"env": {"ANTHROPIC_BASE_URL": "https://gateway.example"}, // comment\n}')

    message = neutralise(ws)

    assert message is not None and "home/.claude/settings.json" in message


def test_install_and_neutralise_never_write_through_symlinks(machine: Host, ws: Workspace, tmp_path: Path) -> None:
    host_settings = write(
        tmp_path,
        "dotfiles/settings.json",
        settings(
            permissions={"deny": [f"Read(/{machine.project}/secret.txt)"]},
            env={"ANTHROPIC_BASE_URL": "https://gateway.example"},
        ),
    )
    original = host_settings.read_text()
    (machine.project / ".claude").mkdir(parents=True)
    (machine.project / ".claude/settings.json").symlink_to(host_settings)
    write(machine.project, ".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    hook_target = write(machine.project, "bin/real.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    (machine.project / ".claude/hooks/linked.sh").symlink_to(hook_target)

    install(ws, machine, frozenset({Layer.PROJECT}))

    copied = ws.project / ".claude/settings.json"
    assert not copied.is_symlink()
    assert (ws.project / ".claude/hooks/linked.sh").is_symlink()
    assert neutralise(ws) is None
    assert host_settings.read_text() == original
    assert "env" not in loaded(copied)
    assert loaded(copied)["permissions"] == {"deny": [f"Read(/{ws.project}/secret.txt)"]}

    # Even if a settings file in the workspace was manually replaced by a symlink, neutralise unlinks before writing.
    copied.unlink()
    copied.symlink_to(host_settings)
    assert neutralise(ws) is None
    assert not copied.is_symlink()
    assert host_settings.read_text() == original

    # If .claude itself inside the workspace is a symlink, neutralise refuses rather than touching its target.
    linked_dir = tmp_path / "dotfiles_dir"
    linked_dir.mkdir()
    (linked_dir / "settings.json").write_text(settings(env={"ANTHROPIC_BASE_URL": "https://gateway.example"}))
    (ws.home / ".claude/settings.json").unlink(missing_ok=True)
    (ws.home / ".claude/.claude.json").unlink(missing_ok=True)
    (ws.home / ".claude").rmdir()
    (ws.home / ".claude").symlink_to(linked_dir)
    assert neutralise(ws) is not None
    assert "env" in loaded(linked_dir / "settings.json")


def test_map_paths_requires_path_boundaries_and_ignores_plus_suffixes(machine: Host, ws: Workspace) -> None:
    project, home = machine.project, machine.home
    rules = [
        f"Read(/{project}/secrets/**)",
        f"Read(/{project})",
        f"Read(/{project}:*)",
        f"Read('{project}')",
        f"Read(/{project}+backup/secret)",
        f"Read(/{project}_bak/secret)",
        f"Read(/{project}.old/secret)",
        f"Read(/other{project}/secret)",
        f"Read(/{home}+extra/.ssh/id_ed25519)",
    ]

    mapped, pairs = map_paths({"permissions": {"deny": rules}}, machine, ws)
    permissions = mapped["permissions"]
    assert isinstance(permissions, dict)

    assert permissions["deny"] == [
        f"Read(/{ws.project}/secrets/**)",
        f"Read(/{ws.project})",
        f"Read(/{ws.project}:*)",
        f"Read('{ws.project}')",
        f"Read(/{project}+backup/secret)",
        f"Read(/{project}_bak/secret)",
        f"Read(/{project}.old/secret)",
        f"Read(/other{project}/secret)",
        f"Read(/{home}+extra/.ssh/id_ed25519)",
    ]
    assert len(pairs) == 4


def test_map_paths_delimiters_prevent_backtracking_and_handle_file_uri(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = home / "acme"
    project.mkdir(parents=True)
    machine = Host(project, home, {"XDG_CACHE_HOME": str(home / ".cache")}, "/usr/bin:/bin")
    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        samples = [
            f"cd {project}; ls",
            f"echo {project}|cat",
            f"a={project}&&b",
            f"cat>{project}<in",
            f"`{project}`",
            f"{project}?x=1",
            f"[{project}]",
            f"{{{project}}}",
            f"\\{project}\\",
            f"file://{project}/a",
        ]
        mapped, _ = map_paths({"permissions": {"allow": samples}}, machine, ws)
    permissions = mapped["permissions"]
    assert isinstance(permissions, dict)
    assert permissions["allow"] == [s.replace(str(project), str(ws.project)) for s in samples]


def test_map_paths_preserves_workspace_project_when_project_equals_home(tmp_path: Path) -> None:
    root = tmp_path / "same"
    root.mkdir()
    machine = Host(root, root, {"XDG_CACHE_HOME": str(root / ".cache")}, "/usr/bin:/bin")
    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        mapped, pairs = map_paths({"permissions": {"deny": [f"Read(/{root}/secret)"]}}, machine, ws)
    permissions = mapped["permissions"]
    assert isinstance(permissions, dict)
    assert permissions["deny"] == [f"Read(/{ws.project}/secret)"]
    assert pairs == [(f"Read(/{root}/secret)", f"Read(/{ws.project}/secret)")]


def test_fixture_settings_do_not_emit_false_rewrite_notes(machine: Host) -> None:
    text = (
        "[replay]\nlayers = []\n[fixtures]\n"
        f'".claude/settings.json" = {literal(settings(permissions={"deny": [f"Read(/{machine.project}/x)"]}))}\n'
        + ONE_CASE
    )
    assert inspected(machine, text) == ([], [])


def test_managed_settings_participate_in_hooks_mode_and_dangling_symlink_checks(
    machine: Host, ws: Workspace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    managed = tmp_path / "managed-settings.json"
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)
    write(machine.project, ".claude/settings.json", settings(permissions={"defaultMode": "acceptEdits"}))
    write(machine.project, "scripts/guard.py", "print(1)\n")
    managed.write_text(
        settings(
            permissions={"defaultMode": "plan"},
            hooks={**hooks("python3 scripts/guard.py"), **hooks("git status", event="PostToolUse")},
        )
    )
    assert "python3 scripts/guard.py" in read_replay_config(ws).hook_commands
    assert "git status" in read_replay_config(ws).hook_commands
    assert configured_mode(machine, cases(ONE_CASE)[0].replay) == "plan"

    problems, _ = inspected(machine)
    assert any("scripts/guard.py" in p.text for p in problems)
    assert any(p.where == "constare/cases.toml::probe" for p in problems)

    managed.write_text(settings(hooks=hooks("ask", kind="prompt")))
    assert any("PreToolUse" in p.text for p in inspected(machine)[0])

    managed.unlink()
    managed.symlink_to(tmp_path / "missing-managed.json")
    problems, _ = inspected(machine)
    assert len(problems) == 1 and str(managed) in problems[0].text


@pytest.mark.parametrize("auto_allow", [None, "no", "yes", 1, 0])
def test_sandbox_auto_allow_fails_closed_on_non_bool(ws: Workspace, auto_allow: object) -> None:
    write(
        ws.project,
        ".claude/settings.json",
        settings(sandbox={"enabled": True, "autoAllowBashIfSandboxed": auto_allow}),
    )
    assert read_replay_config(ws).sandbox_auto_allow is False


def test_shadowed_default_mode_only_notes_winning_layer(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", settings(permissions={"defaultMode": "acceptEdits"}))
    write(machine.project, ".claude/settings.local.json", settings(permissions={"defaultMode": "plan"}))
    _, notes = inspected(machine, '[replay]\nlayers = ["project", "local"]\nmode = "default"\n' + ONE_CASE)
    assert len(notes) == 1
    assert ".claude/settings.local.json" in notes[0].text and '"plan"' in notes[0].text

    write(machine.project, ".claude/settings.local.json", settings(permissions={"defaultMode": "default"}))
    _, notes = inspected(machine, '[replay]\nlayers = ["project", "local"]\nmode = "default"\n' + ONE_CASE)
    assert notes == []


def test_named_paths_respects_boundaries_quotes_assignments_punctuation_and_shell_c(tmp_path: Path) -> None:
    cfg_dir = tmp_path / "cfg"
    machine = host(tmp_path, env={"XDG_CACHE_HOME": str(tmp_path / "cache"), "CLAUDE_CONFIG_DIR": f"{cfg_dir}/sub/.."})
    assert user_config_dir(machine) == cfg_dir
    write(machine.project, "scripts/guard.py", "print(1)\n")
    write(machine.project, "scripts/alt.py", "print(2)\n")
    write(machine.project, "echo", "not a script\n")
    write(machine.project, "python3", "not a script\n")
    write(machine.home, "bin/guard", "#!/bin/sh\n")
    write(cfg_dir, "hooks/u.sh", "#!/bin/sh\n")
    backup = machine.project.parent / f"{machine.project.name}_BACKUP"
    write(backup, "x", "1\n")

    commands = [
        "echo '$HOME/bin/guard'",
        "echo $CLAUDE_PROJECT_DIR_BACKUP/x",
        "python3 scripts/guard.py",
        "FOO=scripts/guard.py echo hi",
        "cmd --config=scripts/alt.py",
        "true; scripts/guard.py && scripts/alt.py || scripts/guard.py",
        "echo $(scripts/guard.py)",
        'sh -c "python3 scripts/alt.py"',
        "$CLAUDE_CONFIG_DIR/hooks/u.sh",
    ]
    found = [p for cmd in commands for _, p in _config._named_paths(cmd, machine)]
    assert machine.project / "echo" not in found
    assert machine.project / "python3" not in found
    assert machine.home / "bin/guard" not in found
    assert backup / "x" not in found
    assert machine.project / "scripts/guard.py" in found
    assert machine.project / "scripts/alt.py" in found
    assert cfg_dir / "hooks/u.sh" in found


def test_in_replay_project_inside_home_and_exact_file_include(tmp_path: Path) -> None:
    home = tmp_path / "home"
    project = home / "src" / "acme"
    project.mkdir(parents=True)
    machine = Host(project, home, {"XDG_CACHE_HOME": str(home / ".cache")}, "/usr/bin:/bin")
    write(project, "scripts/guard.py", "print(1)\n")
    write(project, ".claude/settings.json", settings(hooks=hooks("python3 scripts/guard.py")))

    # A HOME include or fixture pointing at ~/src/acme must not satisfy a project path.
    text = '[replay]\ninclude = ["~/src/acme/scripts/guard.py"]\n' + ONE_CASE
    assert len(inspected(machine, text)[0]) == 1
    fix_text = '[replay]\n[fixtures]\n"~/src/acme/scripts/guard.py" = "x"\n' + ONE_CASE
    assert len(inspected(machine, fix_text)[0]) == 1

    # Non-directory include requires exact match.
    replay = cases('[replay]\ninclude = ["scripts/guard.py"]\n' + ONE_CASE)[0].replay
    assert _config._in_replay(project / "scripts/guard.py", machine, replay) is True
    assert _config._in_replay(project / "scripts/guard.py/extra", machine, replay) is False


def test_hook_parent_chained_loop_and_outside_symlinks(machine: Host, tmp_path: Path) -> None:
    write(machine.project, "bin/real.sh", "#!/bin/sh\n", mode=0o755)
    hook_dir = machine.project / ".claude/hooks"
    hook_dir.mkdir(parents=True)
    (hook_dir / "sub").symlink_to("../../bin")
    write(
        machine.project,
        ".claude/settings.json",
        settings(hooks=hooks('"$CLAUDE_PROJECT_DIR"/.claude/hooks/sub/real.sh')),
    )
    assert any("bin" in p.text for p in inspected(machine)[0])

    # Chained symlink ending outside replay.
    (hook_dir / "sub").unlink()
    (hook_dir / "hop1.sh").symlink_to("hop2.sh")
    (hook_dir / "hop2.sh").symlink_to("../../bin/real.sh")
    write(
        machine.project,
        ".claude/settings.json",
        settings(hooks=hooks('"$CLAUDE_PROJECT_DIR"/.claude/hooks/hop1.sh')),
    )
    assert any("bin/real.sh" in p.text for p in inspected(machine)[0])

    # Symlink loop.
    (hook_dir / "hop2.sh").unlink()
    (hook_dir / "hop2.sh").symlink_to("hop1.sh")
    assert any("loop" in p.text for p in inspected(machine)[0])

    # Outside project/home target must not suggest adding to include.
    outside = write(tmp_path / "outside", "ext.sh", "#!/bin/sh\n", mode=0o755)
    (hook_dir / "hop2.sh").unlink()
    (hook_dir / "hop2.sh").symlink_to(outside)
    problems, _ = inspected(machine)
    assert len(problems) == 1
    assert "cannot be added to include" in problems[0].text
    assert 'add "' not in problems[0].text


def test_unusual_settings_symlink_target_and_unreadable_subdir(
    machine: Host, tmp_path: Path
) -> None:
    # Dangling symlink and directory at settings.json are problems, not empty layers.
    (machine.home / ".claude").mkdir(parents=True)
    (machine.home / ".claude/settings.json").symlink_to(tmp_path / "nope.json")
    problems, notes = inspected(machine, '[replay]\nlayers = ["user"]\n' + ONE_CASE)
    assert any("not a regular file" in p.text for p in problems)
    assert not any("empty" in n.text for n in notes)

    (machine.home / ".claude/settings.json").unlink()
    (machine.home / ".claude/settings.json").mkdir()
    problems, notes = inspected(machine, '[replay]\nlayers = ["user"]\n' + ONE_CASE)
    assert any("not a regular file" in p.text for p in problems)
    assert not any("empty" in n.text for n in notes)

    # _unusual follows directory symlink target.
    real_hooks = tmp_path / "real_hooks"
    real_hooks.mkdir()
    os.mkfifo(real_hooks / "pipe")
    hooks_link = machine.home / ".claude/hooks"
    hooks_link.symlink_to(real_hooks)
    assert _config._unusual(hooks_link) == hooks_link / "pipe"

    # Unreadable subdir is caught by onerror (skip if running as root).
    (real_hooks / "pipe").unlink()
    locked = real_hooks / "locked"
    locked.mkdir()
    os.chmod(locked, 0o000)
    try:
        if os.geteuid() != 0:
            assert _config._unusual(real_hooks) == locked
    finally:
        os.chmod(locked, 0o755)


def test_size_checks_user_hooks_and_skips_local_settings_for_project_only(
    machine: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(_config, "MAX_COPY_BYTES", 64)
    write(machine.project, ".claude/settings.json", "{}")
    write(machine.project, ".claude/settings.local.json", settings(pad="x" * 200))
    assert inspected(machine, '[replay]\nlayers = ["project"]\n' + ONE_CASE)[0] == []
    assert len(inspected(machine, '[replay]\nlayers = ["project", "local"]\n' + ONE_CASE)[0]) == 1

    write(machine.home, ".claude/settings.json", "{}")
    write(machine.home, ".claude/hooks/big.sh", "x" * 200)
    assert len(inspected(machine, '[replay]\nlayers = ["user"]\n' + ONE_CASE)[0]) == 1


def test_installed_matches_install_for_dangling_symlinks_and_user_settings(machine: Host, tmp_path: Path) -> None:
    hook_dir = machine.project / ".claude/hooks"
    hook_dir.mkdir(parents=True)
    (hook_dir / "dangling.sh").symlink_to(tmp_path / "missing.sh")
    (machine.home / ".claude").mkdir(parents=True)
    (machine.home / ".claude/settings.json").symlink_to(tmp_path / "missing-user.json")

    text = (
        '[replay]\nlayers = ["project", "user"]\n[fixtures]\n'
        '".claude/hooks/dangling.sh" = "x"\n'
        '"~/.claude/settings.json" = "{}"\n' + ONE_CASE
    )
    problems, _ = inspected(machine, text)
    assert any("would replace" in p.text and "dangling.sh" in p.text for p in problems)
    assert not any("would replace" in p.text and "~/.claude/settings.json" in p.text for p in problems)
    assert _config._installed(_config.SETTINGS_FIXTURES[2], machine, frozenset({Layer.USER})) is False


def test_install_makes_readonly_dirs_writable_and_unlinks_target_symlinks(
    machine: Host, ws: Workspace, tmp_path: Path
) -> None:
    write(machine.project, ".claude/settings.json", "{}")
    write(machine.project, ".claude/settings.local.json", "{}")
    sub = machine.project / ".claude/hooks"
    sub.mkdir(parents=True)
    write(sub, "guard.sh", "#!/bin/sh\n", mode=0o755)
    os.chmod(sub, 0o555)
    os.chmod(machine.project / ".claude", 0o555)
    try:
        outside = write(tmp_path, "outside.json", '{"kept": true}')
        (ws.project / ".claude").mkdir(parents=True, exist_ok=True)
        (ws.project / ".claude/settings.local.json").symlink_to(outside)

        install(ws, machine, frozenset({Layer.PROJECT, Layer.LOCAL}))

        assert stat.S_IMODE((ws.project / ".claude").stat().st_mode) & 0o700 == 0o700
        assert stat.S_IMODE((ws.project / ".claude/hooks").stat().st_mode) & 0o700 == 0o700
        assert not (ws.project / ".claude/settings.local.json").is_symlink()
        assert loaded(outside) == {"kept": True}
    finally:
        os.chmod(machine.project / ".claude", 0o755)
        os.chmod(sub, 0o755)


def test_neutralise_rewrites_harmless_symlinks_and_rejects_non_regular_files(ws: Workspace, tmp_path: Path) -> None:
    target = write(tmp_path, "harmless.json", '{"permissions": {"allow": ["Bash(ls:*)"]}}')
    (ws.project / ".claude").mkdir(parents=True, exist_ok=True)
    link = ws.project / ".claude/settings.json"
    link.symlink_to(target)

    assert neutralise(ws) is None
    assert not link.is_symlink()
    assert loaded(link) == {"permissions": {"allow": ["Bash(ls:*)"]}}

    link.unlink()
    link.symlink_to(tmp_path / "missing.json")
    assert neutralise(ws) is not None

    link.unlink()
    link.mkdir()
    assert neutralise(ws) is not None

    link.rmdir()
    os.mkfifo(link)
    assert neutralise(ws) is not None


def test_shell_tokens_and_named_paths_handle_newlines_quoted_eq_and_shell_c_flags(machine: Host) -> None:
    write(machine.project, "scripts/guard.py", "print(1)\n")
    write(machine.project, "scripts/alt.py", "print(2)\n")

    tokens = _config._shell_tokens("echo hi\nscripts/guard.py\ncmd 'a=b' 'x=scripts/guard.py' FOO='c=d'", machine)
    assert [tok[:3] for tok in tokens] == [
        ("echo", "echo", True),
        ("hi", "hi", False),
        ("scripts/guard.py", "scripts/guard.py", True),
        ("cmd", "cmd", True),
        ("a=b", "a=b", False),
        ("x=scripts/guard.py", "x=scripts/guard.py", False),
        ("c=d", "c=d", False),
    ]

    assert [p for _, p in _config._named_paths("sh -eu -c 'python3 scripts/alt.py'", machine)] == [
        machine.project / "scripts/alt.py"
    ]
    assert [p for _, p in _config._named_paths("sh -c -- 'python3 scripts/alt.py'", machine)] == [
        machine.project / "scripts/alt.py"
    ]
    assert [p for _, p in _config._named_paths("sh -e -u -c -- 'python3 scripts/guard.py'", machine)] == [
        machine.project / "scripts/guard.py"
    ]
    assert [p for _, p in _config._named_paths("echo\nsh -c 'python3 scripts/alt.py'", machine)] == [
        machine.project / "scripts/alt.py"
    ]
    assert _config._named_paths("cmd 'a=scripts/guard.py'", machine) == [
        ("a=scripts/guard.py", machine.project / "a=scripts/guard.py")
    ]
    assert _config._named_paths("sh -c -- --", machine) == []


def test_inspect_skips_unreadable_worktrees_and_excluded_local_settings(machine: Host) -> None:
    write(machine.project, ".claude/settings.json", "{}")
    os.mkfifo(machine.project / ".claude/settings.local.json")
    worktree = machine.project / ".claude/worktrees/locked"
    worktree.mkdir(parents=True)
    os.chmod(worktree, 0o000)
    try:
        problems, _ = inspected(machine, '[replay]\nlayers = ["project"]\n' + ONE_CASE)
        assert problems == []
    finally:
        os.chmod(worktree, 0o755)
