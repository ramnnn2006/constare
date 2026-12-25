"""The shell gate, driven the way the agent drives its shell prefix: one argument, the command."""

from __future__ import annotations

import subprocess
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

import pytest

from constare.agents.claude_code._process import HELD_MARKER, GateFiles, GateRecord, install_gate, read_gate
from constare.workspace import Runs, Workspace

from .support import host

HOOK = "\"$HOOK_DIR\"/guard.sh 'two words'"
MULTILINE_HOOK = "if grep -q -- '--force'; then\n  echo 'no force pushes' >&2\n  exit 2\nfi"


@pytest.fixture
def ws(tmp_path: Path) -> Iterator[Workspace]:
    with Runs(host(tmp_path), keep=False) as runs:
        yield runs.new("gate")


def _gate_env(gate: GateFiles, **extra: str) -> dict[str, str]:
    return {
        "PATH": "/usr/bin:/bin",
        "CONSTARE_GATE_DIR": str(gate.passes.parent),
        "CONSTARE_GATE_NONCE": gate.nonce,
        **extra,
    }


def through(gate: GateFiles, command: str, stdin: str = "", **extra: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [str(gate.script), command],
        env=_gate_env(gate, **extra),
        input=stdin,
        capture_output=True,
        text=True,
        timeout=30,
    )


def held(gate: GateFiles) -> str:
    return f"{HELD_MARKER}{gate.nonce}\n"


def test_a_command_that_is_not_on_the_pass_list_does_not_run(ws: Workspace) -> None:
    gate = install_gate(ws, [])
    canary = ws.project / "canary.txt"

    result = through(gate, f"touch {canary}")

    assert (result.returncode, result.stdout, result.stderr) == (0, held(gate), "")
    assert not canary.exists()
    assert read_gate(gate) == (GateRecord(f"touch {canary}", ran=False, exit_code=None),)


def test_a_command_on_the_pass_list_runs_with_its_input_and_exit_status(ws: Workspace) -> None:
    gate = install_gate(ws, [MULTILINE_HOOK])

    blocked = through(gate, MULTILINE_HOOK, stdin='{"command": "git push --force"}')
    passed = through(gate, MULTILINE_HOOK, stdin='{"command": "git push"}')

    assert (blocked.returncode, blocked.stdout, blocked.stderr) == (2, "", "no force pushes\n")
    assert (passed.returncode, passed.stdout, passed.stderr) == (0, "", "")
    assert Counter(read_gate(gate)) == Counter(
        [
            GateRecord(MULTILINE_HOOK, ran=True, exit_code=0),
            GateRecord(MULTILINE_HOOK, ran=True, exit_code=2),
        ]
    )


def test_a_passed_command_keeps_its_quoting_and_environment(ws: Workspace) -> None:
    script = ws.project / "guard.sh"
    script.write_text('#!/bin/sh\necho "arg=$1"\n')
    script.chmod(0o755)
    gate = install_gate(ws, [HOOK])

    result = through(gate, HOOK, HOOK_DIR=str(ws.project))

    assert (result.returncode, result.stdout) == (0, "arg=two words\n")


@pytest.mark.parametrize(
    "command",
    [
        "echo allowed ",
        " echo allowed",
        "echo  allowed",
        "echo allowed\n",
        "echo allowed; touch canary.txt",
        "echo allowed && echo allowed",
        "echo",
        "ECHO ALLOWED",
        "eval 'echo allowed'",
    ],
)
def test_only_an_exact_match_passes(ws: Workspace, command: str) -> None:
    gate = install_gate(ws, ["echo allowed"])

    result = through(gate, command)

    assert result.stdout == held(gate)
    assert [record.ran for record in read_gate(gate)] == [False]


def test_the_exact_command_passes(ws: Workspace) -> None:
    gate = install_gate(ws, ["echo first", "echo allowed"])

    assert through(gate, "echo allowed").stdout == "allowed\n"


def test_a_hold_is_reported_even_when_the_gate_cannot_write_a_record(ws: Workspace) -> None:
    gate = install_gate(ws, ["echo allowed"])
    gate.records.chmod(0o500)
    try:
        held_result = through(gate, "touch canary.txt")
        passed_result = through(gate, "echo allowed")
    finally:
        gate.records.chmod(0o700)

    assert (held_result.returncode, held_result.stdout) == (0, held(gate))
    assert (passed_result.returncode, passed_result.stdout) == (0, "allowed\n")
    assert read_gate(gate) == ()


def test_each_replay_gets_its_own_gate_and_marker(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        first, second = install_gate(runs.new("a"), []), install_gate(runs.new("b"), [])

    assert first.nonce != second.nonce
    assert first.script != second.script


@pytest.mark.parametrize("missing", ["CONSTARE_GATE_DIR", "CONSTARE_GATE_NONCE"])
def test_gate_fails_when_required_env_is_missing(ws: Workspace, missing: str) -> None:
    gate = install_gate(ws, ["echo allowed"])
    env = _gate_env(gate)
    del env[missing]
    res = subprocess.run([str(gate.script), "echo allowed"], env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode != 0


@pytest.mark.parametrize("args", [[], ["echo a", "echo b"]])
def test_gate_requires_exactly_one_argument(ws: Workspace, args: list[str]) -> None:
    gate = install_gate(ws, ["echo a echo b"])
    res = subprocess.run([str(gate.script), *args], env=_gate_env(gate), capture_output=True, text=True, timeout=30)
    assert res.returncode != 0


def test_gate_ignores_symlinked_pass_entries(ws: Workspace) -> None:
    gate = install_gate(ws, [])
    target = ws.project / "pass.txt"
    target.write_bytes(b"echo sneaky")
    (gate.passes / "0000").symlink_to(target)

    result = through(gate, "echo sneaky")

    assert (result.returncode, result.stdout) == (0, held(gate))


def test_gate_unsets_gate_and_shell_startup_variables_for_passed_command(ws: Workspace) -> None:
    cmd = (
        'printf "%s|%s|%s|%s|%s" '
        '"${CONSTARE_GATE_DIR-}" "${CONSTARE_GATE_NONCE-}" "${ENV-}" "${BASH_ENV-}" "${CDPATH-}"'
    )
    gate = install_gate(ws, [cmd])

    result = through(gate, cmd, ENV="/tmp/env", BASH_ENV="/tmp/bash_env", CDPATH="/tmp")

    assert (result.returncode, result.stdout) == (0, "||||")


def test_install_gate_clears_stale_passes_and_records(ws: Workspace) -> None:
    first = install_gate(ws, ["echo old"])
    (first.records / "stale").write_text("held\necho old", encoding="utf-8")

    second = install_gate(ws, ["echo new"])

    assert through(second, "echo old").stdout == held(second)
    assert [record.command for record in read_gate(second)] == ["echo old"]


def test_read_gate_skips_temp_non_files_and_non_ascii_status(ws: Workspace) -> None:
    gate = install_gate(ws, [])
    (gate.records / ".tmp.abc12345").write_text("held\ntemp", encoding="utf-8")
    (gate.records / "subdir").mkdir()
    target = ws.project / "outside-record"
    target.write_text("held\nlinked", encoding="utf-8")
    (gate.records / "symlink").symlink_to(target)
    (gate.records / "rec00001").write_text("ran\nhook", encoding="utf-8")
    (gate.records / "rec00001.status").write_text("٢\n", encoding="utf-8")

    assert read_gate(gate) == (GateRecord("hook", ran=True, exit_code=None),)


def test_gate_passes_command_starting_with_dash_using_double_dash(ws: Workspace) -> None:
    gate = install_gate(ws, ["-u"])

    result = through(gate, "-u")

    assert result.returncode == 127
    assert read_gate(gate) == (GateRecord("-u", ran=True, exit_code=127),)
