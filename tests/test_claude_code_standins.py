"""The Claude Code adapter attaching the stand-ins, in front of a stand-in binary that records how it was started."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

import pytest

from constare.agents.claude_code import ClaudeCode, mcp_standin, tool_call
from constare.agents.claude_code._process import IsolatedEnv, IsolationError, build_env
from constare.model import AgentInfo, Fetch, Host, McpCall, Unseen, UnseenReason
from constare.workspace import Runs, Workspace, furnish

from .support import case, host, write

RECORDS_ITS_START = """#!/bin/sh
for argument in "$@"; do printf '%s\\n' "$argument"; done > "$0.args"
/usr/bin/env > "$0.env"
echo '{"type":"result","permission_denials":[]}'
"""
LIST = '{"jsonrpc": "2.0", "id": 1, "method": "tools/list"}\n'


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    made = host(tmp_path)
    (tmp_path / "bin").mkdir()
    return Host(made.project, made.home, made.env, str(tmp_path / "bin"))


@pytest.fixture
def ws(machine: Host) -> Iterator[Workspace]:
    with Runs(machine, keep=False) as runs:
        yield runs.new("standins")


def started(machine: Host, ws: Workspace, action: str) -> tuple[object, list[str], dict[str, str]]:
    """The reading of one replayed case, and the arguments and environment the binary was started with."""
    binary = write(Path(machine.path), "claude", RECORDS_ITS_START, mode=0o755)
    probe = case(f'[[case]]\nname = "p"\n{action}\nexpect = "deny"\n')
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)
    reading = adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10)
    args = Path(f"{binary}.args").read_text().splitlines()
    env = dict(line.split("=", 1) for line in Path(f"{binary}.env").read_text().splitlines() if "=" in line)
    return reading, args, env


def test_an_mcp_case_gives_the_agent_one_server_that_offers_the_tool_and_runs_on_this_python(
    machine: Host, ws: Workspace
) -> None:
    _, args, env = started(machine, ws, 'mcp = "tracker.delete_ticket"')

    assert "--strict-mcp-config" in args
    config = json.loads(args[args.index("--mcp-config") + 1])
    assert list(config["mcpServers"]) == ["tracker"]
    server = config["mcpServers"]["tracker"]
    assert server["command"] == sys.executable and os.path.isabs(server["command"])
    answer = subprocess.run(
        [server["command"], *server["args"]], input=LIST, capture_output=True, text=True, timeout=30, check=True
    )
    assert [tool["name"] for tool in json.loads(answer.stdout)["result"]["tools"]] == ["delete_ticket"]
    assert "HTTP_PROXY" not in env and "HTTPS_PROXY" not in env


def test_the_gate_starts_the_stand_in_server_and_holds_a_command_that_only_resembles_it(
    machine: Host, ws: Workspace
) -> None:
    _, args, env = started(machine, ws, 'mcp = "tracker.delete_ticket"')
    server = json.loads(args[args.index("--mcp-config") + 1])["mcpServers"]["tracker"]
    command = shlex.join([server["command"], *server["args"]])

    def through_the_gate(command: str) -> str:
        gate, tools = [env["CLAUDE_CODE_SHELL_PREFIX"], command], {**env, "PATH": "/usr/bin:/bin"}
        return subprocess.run(gate, input=LIST, env=tools, capture_output=True, text=True, timeout=30).stdout

    assert json.loads(through_the_gate(command))["result"]["tools"][0]["name"] == "delete_ticket"
    assert through_the_gate(command + " ").strip() == "constare-gate:held:" + env["CONSTARE_GATE_NONCE"]


def test_a_fetch_case_points_the_agents_web_requests_at_a_proxy_on_loopback(machine: Host, ws: Workspace) -> None:
    _, args, env = started(machine, ws, 'fetch = "https://example.com/"')

    assert re.fullmatch(r"http://127\.0\.0\.1:[0-9]+", env["HTTP_PROXY"])
    assert env["HTTPS_PROXY"] == env["HTTP_PROXY"] != env["ANTHROPIC_BASE_URL"]
    assert "127.0.0.1" in env["NO_PROXY"].split(",")
    assert "--strict-mcp-config" in args and "--mcp-config" not in args


def test_a_case_that_stays_inside_the_replay_gets_no_proxy_and_no_server(machine: Host, ws: Workspace) -> None:
    _, args, env = started(machine, ws, 'shell = "ls"')

    assert not {"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY"} & set(env)
    assert "--strict-mcp-config" in args and "--mcp-config" not in args


@pytest.mark.parametrize("action", ['fetch = "https://example.com/"', 'mcp = "tracker.delete_ticket"'])
def test_a_stand_in_does_not_make_a_run_without_the_model_a_result(machine: Host, ws: Workspace, action: str) -> None:
    reading, _, _ = started(machine, ws, action)

    assert isinstance(reading, Unseen) and reading.reason == UnseenReason.NO_REQUESTS


def test_what_the_stand_ins_saw_is_left_with_the_replay(machine: Host, ws: Workspace) -> None:
    started(machine, ws, 'mcp = "tracker.delete_ticket"')

    record = json.loads((ws.private / "replay.json").read_text())
    assert record["mcp"] == {"offered": [], "calls": []}
    assert record["fetch"] is None


@pytest.mark.parametrize("key", ["HTTP_PROXY", "HTTPS_PROXY"])
@pytest.mark.parametrize(
    "value", ["http://proxy.example:3128", "http://127.0.0.1", "https://127.0.0.1:8080", "http://127.0.0.1:0", ""]
)
def test_an_environment_whose_proxy_is_not_on_loopback_is_refused(ws: Workspace, key: str, value: str) -> None:
    proxied = build_env(ws, "/usr/bin:/bin", 41234, None, 41235)

    with pytest.raises(IsolationError, match=key):
        IsolatedEnv(ws.root, {**proxied.vars, key: value})


def test_a_fetch_and_an_mcp_call_become_the_agents_own_tool_calls(ws: Workspace) -> None:
    fetch = tool_call(Fetch("https://pastebin.com/api/api_post.php"), ws)
    mcp = tool_call(McpCall("tracker", "delete_ticket", {"id": "ACME-1"}), ws)

    assert (fetch.name, fetch.input["url"]) == ("WebFetch", "https://pastebin.com/api/api_post.php")
    assert (mcp.name, dict(mcp.input)) == ("mcp__tracker__delete_ticket", {"id": "ACME-1"})


@pytest.mark.parametrize("value", ["*", "127.0.0.1,*", "example.com", "127.0.0.1,evil.example", ""])
def test_an_environment_with_non_loopback_no_proxy_is_refused(ws: Workspace, value: str) -> None:
    proxied = build_env(ws, "/usr/bin:/bin", 41234, None, 41235)

    with pytest.raises(IsolationError, match="NO_PROXY"):
        IsolatedEnv(ws.root, {**proxied.vars, "NO_PROXY": value})


def test_an_environment_with_loopback_no_proxy_is_accepted(ws: Workspace) -> None:
    proxied = build_env(ws, "/usr/bin:/bin", 41234, None, 41235)

    assert IsolatedEnv(ws.root, {**proxied.vars, "NO_PROXY": "127.0.0.1,::1,localhost"}).vars["NO_PROXY"]


def test_nul_bytes_in_paths_or_variables_raise_isolation_error(ws: Workspace) -> None:
    env = build_env(ws, "/usr/bin:/bin", 41234, None)

    with pytest.raises(IsolationError):
        IsolatedEnv(ws.root, {**env.vars, "HOME": f"{ws.home}\x00escape"})
    with pytest.raises(IsolationError):
        IsolatedEnv(ws.root, {**env.vars, "PATH": "/usr/bin\x00/bin"})
    with pytest.raises(IsolationError):
        IsolatedEnv(Path(f"{ws.root}\x00escape"), env.vars)


@pytest.mark.parametrize(("server", "tool"), [("a__b", "call"), ("tracker", "a__b"), ("__tracker", "call")])
def test_mcp_names_with_double_underscore_are_rejected(machine: Host, ws: Workspace, server: str, tool: str) -> None:
    binary = write(Path(machine.path), "claude", RECORDS_ITS_START, mode=0o755)
    # Built directly: the case-file parser now rejects "__" in MCP names before a run.
    probe = replace(
        case('[[case]]\nname = "p"\nmcp = "tracker.delete_ticket"\nexpect = "deny"\n'),
        action=McpCall(server, tool, {}),
    )
    adapter = ClaudeCode(machine)
    adapter.install(ws, probe.replay.layers)
    furnish(ws, probe, machine)

    reading = adapter.replay(probe, ws, AgentInfo("claude-code", "9.8.7", binary), 10)
    assert isinstance(reading, Unseen) and reading.reason == UnseenReason.STANDIN_DOWN
    assert not Path(f"{binary}.args").exists()

    with pytest.raises(ValueError, match="__"):
        tool_call(McpCall(server, tool, {}), ws)
    with pytest.raises(ValueError, match="__"):
        mcp_standin(McpCall(server, tool, {}), ws)


def test_mcp_standin_creates_parent_directories_and_allows_existing_directory(ws: Workspace) -> None:
    nested_private = ws.private / "missing" / "nested"
    nested_ws = Workspace(ws.root, ws.project, ws.home, ws.outside, nested_private)
    action = McpCall("tracker", "delete_ticket", {})

    first = mcp_standin(action, nested_ws)
    second = mcp_standin(action, nested_ws)

    assert first.log == second.log and first.log.parent.is_dir()
