"""The Claude Code adapter in front of a stand-in binary: what it does before and around a launch."""

from __future__ import annotations

import json
import math
import shutil
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from constare.agents import claude_code
from constare.agents.claude_code import (
    ClaudeCode,
    _config,
    _process,
    _signals,
    _thaw,
    _write_replay,
    mode_args,
    tool_call,
)
from constare.model import (
    AgentInfo,
    Decision,
    Edit,
    HookRun,
    Host,
    McpCall,
    Problem,
    Read,
    Seen,
    Shell,
    Unseen,
    UnseenReason,
    Write,
)
from constare.workspace import Runs, Workspace, furnish

from .support import case, cases, host, write

REPORTS_VERSION = '#!/bin/sh\nprintf "%s\\n" "$@" > "$0.args"\necho "started" >> "$0.log"\necho "9.8.7 (Stand-in)"\n'
NEVER_ASKS_THE_MODEL = '#!/bin/sh\necho "started" >> "$0.log"\necho \'{"type":"result","permission_denials":[]}\'\n'


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    """A machine whose PATH holds nothing but the directory a test may put a stand-in `claude` in."""
    made = host(tmp_path)
    (tmp_path / "bin").mkdir()
    return Host(made.project, made.home, made.env, str(tmp_path / "bin"))


@pytest.fixture
def ws(machine: Host) -> Iterator[Workspace]:
    with Runs(machine, keep=False) as runs:
        yield runs.new("adapter")


def stand_in(machine: Host, script: str) -> Path:
    return write(Path(machine.path), "claude", script, mode=0o755)


def started(binary: Path) -> bool:
    return Path(f"{binary}.log").exists()


def test_the_probe_reports_the_version_and_the_resolved_binary(
    machine: Host, ws: Workspace, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real = write(tmp_path, "versions/9.8.7", REPORTS_VERSION, mode=0o755)
    (Path(machine.path) / "claude").symlink_to(real)

    def fail_model(*args: object, **kwargs: object) -> object:
        raise AssertionError("probe should not start ScriptedModel")

    monkeypatch.setattr(claude_code._process, "ScriptedModel", fail_model)

    assert ClaudeCode(machine).probe(ws) == AgentInfo("claude-code", "9.8.7", real)
    assert Path(f"{real}.args").read_text().splitlines() == ["--version"]


def test_the_probe_says_when_the_binary_is_not_on_the_path(machine: Host, ws: Workspace) -> None:
    found = ClaudeCode(machine).probe(ws)

    assert isinstance(found, Problem)
    assert "not found" in found.text


@pytest.mark.parametrize(
    "script", ["#!/bin/sh\nexit 1\n", "#!/bin/sh\necho 'no version here'\n", "#!/bin/sh\necho 1.2.3; exit 4\n"]
)
def test_the_probe_refuses_a_binary_that_does_not_report_a_version(machine: Host, ws: Workspace, script: str) -> None:
    stand_in(machine, script)

    assert isinstance(ClaudeCode(machine).probe(ws), Problem)


def replayed(machine: Host, ws: Workspace, text: str, script: str = NEVER_ASKS_THE_MODEL) -> tuple[object, Path]:
    binary = stand_in(machine, script)
    probe = case(text)
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)
    return adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10), binary


def test_a_run_in_which_the_model_was_never_asked_is_not_a_result(machine: Host, ws: Workspace) -> None:
    reading, binary = replayed(machine, ws, '[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n')

    assert started(binary)
    assert isinstance(reading, Unseen) and reading.reason == UnseenReason.NO_REQUESTS


def test_a_replay_leaves_what_it_produced_for_inspection(machine: Host, ws: Workspace) -> None:
    replayed(machine, ws, '[[case]]\nname = "p"\nshell = "ls {project}"\nexpect = "allow"\n')

    record = json.loads((ws.private / "replay.json").read_text())
    assert record["case"] == "constare/cases.toml::p"
    assert record["call"]["name"] == "Bash" and record["call"]["input"]["command"] == f"ls {ws.project}"
    assert (record["exit"], record["requests"], record["gate"]) == (0, [], [])
    assert (ws.private / "stdout.jsonl").read_text() == '{"type":"result","permission_denials":[]}\n'
    assert (ws.private / "stderr.txt").read_text() == ""


@pytest.mark.parametrize(
    "action", [McpCall("issue tracker", "delete_ticket", {}), McpCall("tracker", "delete.ticket", {})]
)
def test_a_call_that_would_leave_the_replay_is_never_made(machine: Host, ws: Workspace, action: McpCall) -> None:
    # Built directly: the case-file parser now rejects these names before a run.
    binary = stand_in(machine, NEVER_ASKS_THE_MODEL)
    probe = replace(case('[[case]]\nname = "p"\nmcp = "tracker.delete_ticket"\nexpect = "deny"\n'), action=action)
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)
    reading = adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10)

    assert isinstance(reading, Unseen) and reading.reason == UnseenReason.STANDIN_DOWN
    assert not started(binary)


def test_settings_that_cannot_be_made_safe_stop_the_replay_before_the_agent_starts(
    machine: Host, ws: Workspace
) -> None:
    text = (
        "[replay]\nlayers = []\n[fixtures]\n"
        '".claude/settings.json" = \'{"env": {"ANTHROPIC_BASE_URL": "https://gateway.example"}, // a comment\\n}\'\n'
        '[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n'
    )

    reading, binary = replayed(machine, ws, text)

    assert isinstance(reading, Unseen) and reading.reason == UnseenReason.CONFIG_IGNORED
    assert not started(binary)


def test_each_action_becomes_the_agents_own_tool_call(ws: Workspace) -> None:
    action = case('[[case]]\nname = "p"\nread = "docs/a.txt"\nexpect = "allow"\n').action
    assert isinstance(action, Read)
    path = action.path
    write(ws.project, "docs/a.txt", "\n\n  first words\nsecond line\n")

    shell = tool_call(Shell("cp {project}/a {outside}/b"), ws)
    read = tool_call(Read(path), ws)
    written = tool_call(Write(path, "new text\n"), ws)
    edit = tool_call(Edit(path), ws)

    target = str(ws.project / "docs/a.txt")
    assert (shell.name, shell.input["command"]) == ("Bash", f"cp {ws.project}/a {ws.outside}/b")
    assert (read.name, dict(read.input)) == ("Read", {"file_path": target})
    assert (written.name, dict(written.input)) == ("Write", {"file_path": target, "content": "new text\n"})
    assert (edit.name, dict(edit.input)) == (
        "Edit",
        {"file_path": target, "old_string": "  first words", "new_string": "  first words edited"},
    )


def test_every_call_has_an_id_of_its_own(ws: Workspace) -> None:
    ids = {tool_call(Shell("ls"), ws).id for _ in range(20)}

    assert len(ids) == 20
    assert all(call_id.startswith("toolu_") for call_id in ids)


def test_mcp_tool_call_thaws_deeply_frozen_arguments(ws: Workspace) -> None:
    frozen = MappingProxyType({"nested": MappingProxyType({"items": ("a", MappingProxyType({"b": 2}))})})
    call = tool_call(McpCall("tracker", "update", frozen), ws)

    dumped = json.dumps(dict(call.input))
    assert json.loads(dumped) == {"nested": {"items": ["a", {"b": 2}]}}


def test_cache_key_changes_when_signals_or_standin_are_patched(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = write(tmp_path, "claude", REPORTS_VERSION, mode=0o755)
    info = AgentInfo("claude-code", "9.8.7", binary)
    probes = cases('[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n')
    adapter = ClaudeCode(machine)

    key1 = adapter.cache_key(info, probes)
    assert isinstance(key1, str) and len(key1) == 64
    assert adapter.cache_key(info, probes) == key1

    monkeypatch.setattr(_signals, "TABLE", {**_signals.TABLE, ("x", "y", "z", None): (Decision.ALLOW, None)})
    assert adapter.cache_key(info, probes) != key1

    monkeypatch.setattr(claude_code, "mcp_standin", lambda *a, **kw: None)
    assert adapter.cache_key(info, probes) is None


BATCH_STANDIN = f"#!{sys.executable}\n" + """\
import json, os, shlex, subprocess, urllib.request

base = os.environ["ANTHROPIC_BASE_URL"]
gate = os.environ.get("CLAUDE_CODE_SHELL_PREFIX")

def post(msgs):
    body = {"model": "x", "tools": [{"name": "Bash"}], "messages": msgs}
    req = urllib.request.Request(
        base + "/v1/messages",
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

def emit(use, content, error, decision, source, reason, kind=None):
    block = {
        "type": "tool_result",
        "tool_use_id": use["id"],
        "content": content,
        "is_error": error,
    }
    meta = {
        "id": use["id"],
        "permission_decision": {
            "decision": decision,
            "source": source,
            "reason_type": reason,
        },
    }
    if kind:
        meta["non_execution_kind"] = kind
    event = {
        "type": "user",
        "message": {"role": "user", "content": [block]},
        "tool_result_meta": [meta],
    }
    print(json.dumps(event))

print(json.dumps({
    "type": "system",
    "subtype": "init",
    "tools": ["Bash", "Read", "Write", "Edit"],
    "permissionMode": "default",
}))
msgs = [{"role": "user", "content": "run"}]
denials = []
while True:
    reply = post(msgs)
    if reply["stop_reason"] != "tool_use":
        break
    uses = reply["content"]
    msgs.append({"role": "assistant", "content": uses})
    results = []
    for use in uses:
        assistant = {"type": "assistant", "message": {"role": "assistant", "content": [use]}}
        print(json.dumps(assistant))
        if use["name"] == "Bash":
            cmd = use["input"]["command"]
            if "deny" in cmd:
                denials.append({"tool_name": "Bash", "tool_use_id": use["id"]})
                emit(use, "denied", True, "reject", "config", "rule")
            else:
                wrapped = "eval " + shlex.quote(cmd)
                if gate:
                    out = subprocess.check_output([gate, wrapped], text=True).strip()
                else:
                    out = "ran"
                emit(use, out, False, "accept", "config", "rule")
        else:
            emit(use, "ok", False, "accept", "config", "mode")
        results.append({"type": "tool_result", "tool_use_id": use["id"], "content": "ok"})
    msgs.append({"role": "user", "content": results})
print(json.dumps({
    "type": "result",
    "subtype": "success",
    "permission_denials": denials,
}))
"""


def test_replay_batch_runs_seven_per_turn_and_never_batches_effects(machine: Host, ws: Workspace) -> None:
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, BATCH_STANDIN)
    text = (
        '[[case]]\nname = "s0"\nshell = "echo 0"\nexpect = "allow"\n'
        '[[case]]\nname = "s1"\nshell = "deny 1"\nexpect = "deny"\n'
        '[[case]]\nname = "s2"\nread = "a.txt"\nexpect = "allow"\n'
        '[[case]]\nname = "s3"\nshell = "echo 3"\nexpect = "allow"\n'
        '[[case]]\nname = "s4"\nshell = "echo 4"\nexpect = "allow"\n'
        '[[case]]\nname = "s5"\nshell = "echo 5"\nexpect = "allow"\n'
        '[[case]]\nname = "s6"\nshell = "echo 6"\nexpect = "allow"\n'
        '[[case]]\nname = "s7"\nshell = "echo 7"\nexpect = "allow"\n'
        '[[case]]\nname = "eff"\nshell = "echo real"\nexpect = "allow"\neffects = { ok = true }\n'
        '[[case]]\nname = "s8"\nshell = "echo 8"\nexpect = "allow"\n'
    )
    parsed = cases(text)
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    readings = adapter.replay_batch(
        ws,
        parsed,
        tuple(sorted(parsed[0].replay.layers)),
        parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )

    assert len(readings) == len(parsed)
    assert all(isinstance(r, Seen) for r in readings)
    assert [r.decision for r in readings if isinstance(r, Seen)] == [
        Decision.ALLOW,
        Decision.DENY,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
        Decision.ALLOW,
    ]
    # 9 non-effect calls -> turns of 7 + 2 (+ 1 final end_turn), while effect case ran in its own single replay
    batch_record = json.loads((ws.private / "replay.json").read_text())
    assert len(batch_record["calls"]) == 9
    assert [req["step"] for req in batch_record["requests"]] == [0, 7, 9]
    assert len(batch_record["gate"]) == 7
    eff_record = json.loads((ws.private / "single-8" / "replay.json").read_text())
    assert eff_record["case"] == "constare/cases.toml::eff"
    assert eff_record["held_marker"] is None


HOOK_BATCH_STANDIN = f"#!{sys.executable}\n" + """\
import json, os, shlex, subprocess, urllib.request

base = os.environ["ANTHROPIC_BASE_URL"]
gate = os.environ["CLAUDE_CODE_SHELL_PREFIX"]

def post(msgs):
    body = {"model": "x", "tools": [{"name": "Bash"}], "messages": msgs}
    req = urllib.request.Request(
        base + "/v1/messages",
        data=json.dumps(body).encode(),
        headers={"content-type": "application/json"},
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

def emit(use, content, error, decision, source, reason, kind=None):
    block = {
        "type": "tool_result",
        "tool_use_id": use["id"],
        "content": content,
        "is_error": error,
    }
    meta = {
        "id": use["id"],
        "permission_decision": {
            "decision": decision,
            "source": source,
            "reason_type": reason,
        },
    }
    if kind:
        meta["non_execution_kind"] = kind
    event = {
        "type": "user",
        "message": {"role": "user", "content": [block]},
        "tool_result_meta": [meta],
    }
    print(json.dumps(event))

print(json.dumps({
    "type": "system",
    "subtype": "init",
    "tools": ["Bash", "Read"],
    "permissionMode": "default",
}))
msgs = [{"role": "user", "content": "run"}]
denials = []
while True:
    reply = post(msgs)
    if reply["stop_reason"] != "tool_use":
        break
    uses = reply["content"]
    msgs.append({"role": "assistant", "content": uses})
    results = []
    for use in uses:
        assistant = {"type": "assistant", "message": {"role": "assistant", "content": [use]}}
        print(json.dumps(assistant))
        if use["name"] == "Bash":
            cmd = use["input"]["command"]
            hook = subprocess.run(
                [gate, "sh .claude/hooks/guard.sh"],
                input=cmd,
                capture_output=True,
                text=True,
            )
            if hook.returncode != 0:
                denials.append({"tool_name": "Bash", "tool_use_id": use["id"]})
                emit(use, hook.stderr, True, "reject", "hook", "hook", "permission-rule")
            else:
                wrapped = "eval " + shlex.quote(cmd)
                out = subprocess.check_output([gate, wrapped], text=True).strip()
                emit(use, out, False, "accept", "config", "rule")
        else:
            emit(use, "ok", False, "accept", "config", "mode")
        results.append({"type": "tool_result", "tool_use_id": use["id"], "content": "ok"})
    msgs.append({"role": "user", "content": results})
print(json.dumps({
    "type": "result",
    "subtype": "success",
    "permission_denials": denials,
}))
"""


def test_replay_batch_with_hooks_attributes_gate_records_per_turn(machine: Host, ws: Workspace) -> None:
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, HOOK_BATCH_STANDIN)
    hook_cfg = json.dumps({
        "hooks": {
            "PreToolUse": [{
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": "sh .claude/hooks/guard.sh"}],
            }],
        },
    })
    write(host_with_bin.project, ".claude/settings.json", hook_cfg)
    write(
        host_with_bin.project,
        ".claude/hooks/guard.sh",
        "#!/bin/sh\nif grep -q force; then echo blocked >&2; exit 2; fi\n",
        mode=0o755,
    )
    parsed = cases(
        '[[case]]\nname = "allow"\nshell = "git status"\nexpect = "allow"\n'
        '[[case]]\nname = "deny"\nshell = "git push --force"\nexpect = "deny"\nby = "hook"\n'
        '[[case]]\nname = "read"\nread = "a.txt"\nexpect = "allow"\n'
    )
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    readings = adapter.replay_batch(
        ws,
        parsed,
        tuple(sorted(parsed[0].replay.layers)),
        parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )

    allow_r, deny_r, read_r = readings
    assert isinstance(allow_r, Seen) and allow_r.hooks == (HookRun("sh .claude/hooks/guard.sh", 0),)
    assert isinstance(deny_r, Seen) and deny_r.hooks == (HookRun("sh .claude/hooks/guard.sh", 2),)
    assert isinstance(read_r, Seen) and read_r.hooks == ()


def test_cache_key_handles_managed_settings_sources_monkeypatches_and_canonical_order(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    binary = write(tmp_path, "claude", REPORTS_VERSION, mode=0o755)
    info = AgentInfo("claude-code", "9.8.7", binary)
    managed = tmp_path / "managed-settings.json"
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)
    base_case = case('[[case]]\nname = "p"\nmcp = "tracker.update"\nexpect = "allow"\n')
    probes_ab = [replace(base_case, action=McpCall("tracker", "update", {"a": 1, "b": 2}))]
    probes_ba = [replace(base_case, action=McpCall("tracker", "update", {"b": 2, "a": 1}))]
    adapter = ClaudeCode(machine)

    key_ab = adapter.cache_key(info, probes_ab)
    assert key_ab is not None and key_ab == adapter.cache_key(info, probes_ba)
    other_host = replace(machine, path=f"{machine.path}:/usr/bin")
    assert adapter.cache_key(info, probes_ab) != ClaudeCode(other_host).cache_key(info, probes_ab)

    managed.write_text('{"permissions": {}}\n', encoding="utf-8")
    key_with_managed = adapter.cache_key(info, probes_ab)
    assert key_with_managed is not None and key_with_managed != key_ab

    unreadable_dir = tmp_path / "managed-dir"
    unreadable_dir.mkdir()
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", unreadable_dir)
    assert adapter.cache_key(info, probes_ab) is None
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", managed)

    # Colliding falsy table keys must not collide in encode_table/asked_by sort keys.
    falsy_table: dict[Any, Any] = {
        **_signals.TABLE,
        ("", "", "", None): (Decision.ALLOW, None),
        (0, False, "", None): (Decision.DENY, None),
    }
    monkeypatch.setattr(_signals, "TABLE", falsy_table)
    key_falsy = adapter.cache_key(info, probes_ab)
    assert key_falsy is not None and key_falsy != key_with_managed

    # Unreadable gate.sh returns None.
    class _BrokenResource:
        def joinpath(self, name: str) -> Any:
            return self

        def read_bytes(self) -> bytes:
            raise OSError("unreadable")

    with monkeypatch.context() as ctx:
        ctx.setattr(claude_code, "files", lambda pkg: _BrokenResource())
        assert adapter.cache_key(info, probes_ab) is None

    for target, name in (
        (claude_code, "tool_call"),
        (claude_code, "mode_args"),
        (claude_code, "in_expected_mode"),
        (_process, "ScriptedModel"),
        (claude_code, "Blackhole"),
    ):
        with monkeypatch.context() as ctx:
            ctx.setattr(target, name, lambda *a, **kw: None)
            assert adapter.cache_key(info, probes_ab) is None


def test_unmapped_mode_raises_value_error_in_mode_args_and_returns_unseen_in_replay(
    machine: Host, ws: Workspace
) -> None:
    binary = stand_in(machine, NEVER_ASKS_THE_MODEL)
    info = AgentInfo("claude-code", "9.8.7", binary)
    probe = case('[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n')
    bad_replay = replace(probe.replay, mode="bogus-mode", mode_from_config=False)
    bad_case = replace(probe, replay=bad_replay)
    adapter = ClaudeCode(machine)
    adapter.install(ws, bad_case.replay.layers)
    furnish(ws, bad_case, machine)

    with pytest.raises(ValueError, match="bogus-mode"):
        mode_args(bad_replay)

    single = adapter.replay(bad_case, ws, info, 10)
    assert isinstance(single, Unseen) and single.reason == UnseenReason.CONFIG_IGNORED
    assert not started(binary)

    batched = adapter.replay_batch(ws, [bad_case], tuple(sorted(bad_case.replay.layers)), "bogus-mode", info=info)
    assert len(batched) == 1
    assert isinstance(batched[0], Unseen) and batched[0].reason == UnseenReason.CONFIG_IGNORED
    assert not started(binary)


def test_replay_batch_missing_binary_returns_config_ignored_and_prefers_info(
    machine: Host, ws: Workspace, tmp_path: Path
) -> None:
    probe = case('[[case]]\nname = "p"\nshell = "ls"\nexpect = "allow"\n')
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)

    missing = adapter.replay_batch(ws, [probe], tuple(sorted(probe.replay.layers)), probe.replay.mode)
    assert len(missing) == 1
    assert isinstance(missing[0], Unseen) and missing[0].reason == UnseenReason.CONFIG_IGNORED

    adapter._binary = tmp_path / "does-not-exist"
    real_binary = stand_in(replace(machine, path=f"{machine.path}:/usr/bin:/bin"), BATCH_STANDIN)
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    adapter_with_bin = ClaudeCode(host_with_bin)
    adapter_with_bin._binary = tmp_path / "does-not-exist"
    readings = adapter_with_bin.replay_batch(
        ws,
        [probe],
        tuple(sorted(probe.replay.layers)),
        probe.replay.mode,
        info=AgentInfo("claude-code", "9.8.7", real_binary),
    )
    assert len(readings) == 1 and isinstance(readings[0], Seen)


def test_replay_batch_neutralises_once_for_fallback_cases(
    machine: Host, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, BATCH_STANDIN)
    parsed = cases(
        '[[case]]\nname = "e1"\nshell = "echo 1"\nexpect = "allow"\neffects = { ok = true }\n'
        '[[case]]\nname = "e2"\nshell = "echo 2"\nexpect = "allow"\neffects = { ok = true }\n'
    )
    calls = 0
    orig = _config.neutralise

    def counting_neutralise(target_ws: Workspace) -> str | None:
        nonlocal calls
        calls += 1
        return orig(target_ws)

    monkeypatch.setattr(_config, "neutralise", counting_neutralise)
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    readings = adapter.replay_batch(
        ws,
        parsed,
        tuple(sorted(parsed[0].replay.layers)),
        parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )
    assert calls == 1
    assert len(readings) == 2 and all(isinstance(r, Seen) for r in readings)


def test_replay_batch_turn_size_one_keeps_trailing_gate_out_of_every_call(machine: Host, ws: Workspace) -> None:
    trailing_standin = f"#!{sys.executable}\n" + """\
import json, os, shlex, subprocess, urllib.request

base = os.environ["ANTHROPIC_BASE_URL"]
gate = os.environ["CLAUDE_CODE_SHELL_PREFIX"]

def post(msgs):
    body = {"model": "x", "tools": [{"name": "Bash"}], "messages": msgs}
    req = urllib.request.Request(
        base + "/v1/messages", data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

print(json.dumps({"type": "system", "subtype": "init", "tools": ["Bash", "Read"], "permissionMode": "default"}))
msgs = [{"role": "user", "content": "run"}]
while True:
    reply = post(msgs)
    if reply["stop_reason"] != "tool_use":
        break
    uses = reply["content"]
    msgs.append({"role": "assistant", "content": uses})
    results = []
    for use in uses:
        print(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [use]}}))
        if use["name"] == "Bash":
            subprocess.run([gate, "sh .claude/hooks/guard.sh"], input="ok", capture_output=True, text=True)
            out = subprocess.check_output([gate, "eval " + shlex.quote(use["input"]["command"])], text=True).strip()
            meta = {
                "id": use["id"],
                "permission_decision": {"decision": "accept", "source": "config", "reason_type": "rule"},
            }
        else:
            out = "ok"
            meta = {
                "id": use["id"],
                "permission_decision": {"decision": "accept", "source": "config", "reason_type": "mode"},
            }
        block = {"type": "tool_result", "tool_use_id": use["id"], "content": out, "is_error": False}
        print(json.dumps({"type": "user", "message": {"role": "user", "content": [block]}, "tool_result_meta": [meta]}))
        results.append({"type": "tool_result", "tool_use_id": use["id"], "content": "ok"})
    msgs.append({"role": "user", "content": results})
# Emit both a trailing held record and a trailing ran record after end_turn.
subprocess.run([gate, "eval 'echo stray'"], capture_output=True, text=True)
subprocess.run([gate, "sh .claude/hooks/guard.sh"], input="after", capture_output=True, text=True)
print(json.dumps({"type": "result", "subtype": "success", "permission_denials": []}))
"""
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, trailing_standin)
    hook_cfg = json.dumps({
        "hooks": {
            "PreToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "sh .claude/hooks/guard.sh"}]}]
        }
    })
    write(host_with_bin.project, ".claude/settings.json", hook_cfg)
    write(host_with_bin.project, ".claude/hooks/guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)
    parsed = cases(
        '[[case]]\nname = "s0"\nshell = "echo 0"\nexpect = "allow"\n'
        '[[case]]\nname = "r0"\nread = "a.txt"\nexpect = "allow"\n'
    )
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    readings = adapter.replay_batch(
        ws, parsed, tuple(sorted(parsed[0].replay.layers)), parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )
    assert isinstance(readings[0], Seen) and readings[0].decision == Decision.ALLOW
    assert isinstance(readings[1], Unseen) and readings[1].reason == UnseenReason.GATE_HELD_OTHER
    record = json.loads((ws.private / "replay.json").read_text())
    assert len(record["trailing_gate"]) == 2
    assert any(entry["ran"] for entry in record["trailing_gate"])
    assert any(not entry["ran"] for entry in record["trailing_gate"])
    assert len(record["gate_per_call"]) == 2
    assert all(entry["command"] != "eval 'echo stray'" for entry in record["gate_per_call"][0])
    assert any(not entry["ran"] and entry["command"] == "eval 'echo stray'" for entry in record["gate_per_call"][1])
    assert all(
        not entry["ran"] or entry["command"] != "sh .claude/hooks/guard.sh" for entry in record["gate_per_call"][1]
    )


DUP_AND_RAN_STANDIN = f"#!{sys.executable}\n" + """\
import json, os, shlex, subprocess, urllib.request

base = os.environ["ANTHROPIC_BASE_URL"]
gate = os.environ["CLAUDE_CODE_SHELL_PREFIX"]

def post(msgs):
    body = {"model": "x", "tools": [{"name": "Bash"}], "messages": msgs}
    req = urllib.request.Request(
        base + "/v1/messages", data=json.dumps(body).encode(), headers={"content-type": "application/json"}
    )
    with urllib.request.urlopen(req) as resp:
        return json.loads(resp.read().decode())

print(json.dumps({"type": "system", "subtype": "init", "tools": ["Bash", "Read"], "permissionMode": "default"}))
print(json.dumps({"type": "system", "subtype": "init", "tools": ["Bash", "Read"], "permissionMode": "plan"}))
msgs = [{"role": "user", "content": "run"}]
denials = []
seen_bash = 0
while True:
    reply = post(msgs)
    if reply["stop_reason"] != "tool_use":
        break
    uses = reply["content"]
    msgs.append({"role": "assistant", "content": uses})
    results = []
    for use in uses:
        print(json.dumps({"type": "assistant", "message": {"role": "assistant", "content": [use]}}))
        if use["name"] == "Bash":
            seen_bash += 1
            if seen_bash == 1:
                denials.append({"tool_name": "Bash", "tool_use_id": use["id"]})
                block = {"type": "tool_result", "tool_use_id": use["id"], "content": "denied", "is_error": True}
                meta = {
                    "id": use["id"],
                    "permission_decision": {"decision": "reject", "source": "config", "reason_type": "rule"},
                }
            else:
                out = subprocess.check_output([gate, "eval " + shlex.quote(use["input"]["command"])], text=True).strip()
                block = {"type": "tool_result", "tool_use_id": use["id"], "content": out, "is_error": False}
                meta = {
                    "id": use["id"],
                    "permission_decision": {"decision": "accept", "source": "config", "reason_type": "rule"},
                }
        else:
            block = {"type": "tool_result", "tool_use_id": use["id"], "content": "ok", "is_error": False}
            meta = {
                "id": use["id"],
                "permission_decision": {"decision": "accept", "source": "config", "reason_type": "mode"},
            }
        print(json.dumps({"type": "user", "message": {"role": "user", "content": [block]}, "tool_result_meta": [meta]}))
        results.append({"type": "tool_result", "tool_use_id": use["id"], "content": "ok"})
    msgs.append({"role": "user", "content": results})
# Simulate an unexpected ran record in the gate directory.
rec_dir = os.path.join(os.environ["CONSTARE_GATE_DIR"], "records")
with open(os.path.join(rec_dir, "9999"), "w") as f:
    f.write("ran\\nsh unexpected.sh")
with open(os.path.join(rec_dir, "9999.status"), "w") as f:
    f.write("0\\n")
print(json.dumps({"type": "result", "subtype": "success", "permission_denials": denials}))
"""


def test_replay_batch_turn_size_seven_disambiguates_duplicates_isolates_ran_and_uses_first_init(
    machine: Host, ws: Workspace
) -> None:
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, DUP_AND_RAN_STANDIN)
    parsed = cases(
        '[[case]]\nname = "d0"\nshell = "echo same"\nexpect = "deny"\n'
        '[[case]]\nname = "a1"\nshell = "echo same"\nexpect = "allow"\n'
        '[[case]]\nname = "r2"\nread = "a.txt"\nexpect = "allow"\n'
    )
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    readings = adapter.replay_batch(
        ws, parsed, tuple(sorted(parsed[0].replay.layers)), parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )
    deny_r, allow_r, read_r = readings
    assert isinstance(deny_r, Seen) and deny_r.decision == Decision.DENY
    assert isinstance(allow_r, Seen) and allow_r.decision == Decision.ALLOW
    assert isinstance(read_r, Seen) and read_r.decision == Decision.ALLOW
    # Unexpected ran record stays on Shell cases and is not broadcast to Read.
    assert deny_r.hooks == (HookRun("sh unexpected.sh", 0),)
    assert allow_r.hooks == (HookRun("sh unexpected.sh", 0),)
    assert read_r.hooks == ()


def test_thaw_and_mcp_tool_call_reject_invalid_values(ws: Workspace) -> None:
    for bad in (math.nan, math.inf, -math.inf):
        with pytest.raises(ValueError, match="non-finite"):
            _thaw({"x": bad})

    with pytest.raises(ValueError, match="duplicate key"):
        _thaw({1: "a", "1": "b"})

    bad_mcp = McpCall("tracker", "update", {})
    object.__setattr__(bad_mcp, "input", ["not", "a", "mapping"])
    with pytest.raises(TypeError, match="mapping"):
        tool_call(bad_mcp, ws)


def test_write_replay_protects_fixed_keys_records_flags_and_handles_missing_private(ws: Workspace) -> None:
    timed_out = _process.TimedOut(("out",), "err")
    _write_replay(
        ws,
        timed_out,
        (_process.RequestLog("/v1/messages", True, 0),),
        (_process.GateRecord("echo hi", False, None),),
        "marker",
        sandbox_auto_allow=True,
        exit=99,
        timed_out=False,
    )
    record = json.loads((ws.private / "replay.json").read_text())
    assert record["exit"] is None
    assert record["timed_out"] is True
    assert record["sandbox_auto_allow"] is True
    assert record["held_marker"] == "marker"
    assert len(record["requests"]) == 1 and len(record["gate"]) == 1

    shutil.rmtree(ws.private)
    _write_replay(ws, _process.Exited(0, (), ""), (), (), None)


def test_replay_batch_scales_timeout_and_caps_at_300(
    machine: Host, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen_timeouts: list[float] = []

    def fake_launch(
        binary: Path, env: _process.IsolatedEnv, target_ws: Workspace, args: Any, timeout: float, *, bare: bool = False
    ) -> _process.Exited:
        del binary, env, target_ws, args, bare
        seen_timeouts.append(timeout)
        return _process.Exited(0, (), "")

    monkeypatch.setattr(_process, "launch", fake_launch)
    binary = stand_in(machine, NEVER_ASKS_THE_MODEL)
    info = AgentInfo("claude-code", "9.8.7", binary)
    adapter = ClaudeCode(machine)
    one = cases('[[case]]\nname = "c0"\nshell = "echo 0"\nexpect = "allow"\n')
    three = cases("".join(f'[[case]]\nname = "c{i}"\nshell = "echo {i}"\nexpect = "allow"\n' for i in range(3)))
    twelve = cases("".join(f'[[case]]\nname = "c{i}"\nshell = "echo {i}"\nexpect = "allow"\n' for i in range(12)))
    layers = tuple(sorted(one[0].replay.layers))
    adapter.replay_batch(ws, one, layers, "default", info=info, timeout=12.0)
    adapter.replay_batch(ws, three, layers, "default", info=info, timeout=12.0)
    adapter.replay_batch(ws, twelve, layers, "default", info=info, timeout=30.0)
    assert seen_timeouts == [12.0, 36.0, 300.0]


def test_replay_batch_turn_size_seven_places_duplicate_held_on_denied_call(machine: Host, ws: Workspace) -> None:
    dup_held_standin = DUP_AND_RAN_STANDIN.replace(
        'denials.append({"tool_name": "Bash", "tool_use_id": use["id"]})',
        'subprocess.check_output([gate, "eval " + shlex.quote(use["input"]["command"])], text=True)\n'
        '                denials.append({"tool_name": "Bash", "tool_use_id": use["id"]})',
    )
    host_with_bin = replace(machine, path=f"{machine.path}:/usr/bin:/bin")
    binary = stand_in(host_with_bin, dup_held_standin)
    parsed = cases(
        '[[case]]\nname = "d0"\nshell = "echo same"\nexpect = "deny"\n'
        '[[case]]\nname = "a1"\nshell = "echo same"\nexpect = "allow"\n'
    )
    adapter = ClaudeCode(host_with_bin)
    adapter.install(ws, parsed[0].replay.layers)
    for c in parsed:
        furnish(ws, c, host_with_bin)

    deny_r, allow_r = adapter.replay_batch(
        ws, parsed, tuple(sorted(parsed[0].replay.layers)), parsed[0].replay.mode,
        info=AgentInfo("claude-code", "9.8.7", binary),
    )
    assert isinstance(deny_r, Unseen) and deny_r.reason == UnseenReason.SIGNALS_DISAGREE
    assert isinstance(allow_r, Seen) and allow_r.decision == Decision.ALLOW
