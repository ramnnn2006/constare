"""Launching a process in the constructed environment, and the scripted model it talks to."""

from __future__ import annotations

import http.client
import json
import os
import shutil
import socket
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

import constare.agents.claude_code._process as process_mod
from constare.agents.claude_code._process import (
    MOCK_API_KEY,
    PROMPT,
    Exited,
    IsolatedEnv,
    IsolationError,
    ScriptedModel,
    TimedOut,
    ToolCall,
    _launch_process,
    build_env,
    install_gate,
    launch,
)
from constare.workspace import Runs, Workspace

from .support import host, write

REPORTING_BINARY = """#!/bin/sh
echo "ARGS:$*"
echo "CWD:$(pwd -P)"
env | sed 's/^/ENV:/'
if read -r line; then echo "STDIN:data"; else echo "STDIN:empty"; fi
echo "something on stderr" >&2
exit 7
"""
SHELL_OWN_VARIABLES = {"PWD", "OLDPWD", "SHLVL", "_"}


@pytest.fixture
def ws(tmp_path: Path) -> Any:
    with Runs(host(tmp_path), keep=False) as runs:
        yield runs.new("process")


def binary(tmp_path: Path, script: str) -> Path:
    return write(tmp_path, "fake-agent", script, mode=0o755)


def test_the_process_sees_only_the_constructed_environment(
    tmp_path: Path, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "a-real-credential")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/home/someone/.claude")
    env = build_env(ws, "/usr/bin:/bin", 41234, None)

    result = launch(binary(tmp_path, REPORTING_BINARY), env, ws, [], timeout=10)

    assert isinstance(result, Exited)
    seen = dict(line[4:].split("=", 1) for line in result.stdout if line.startswith("ENV:"))
    assert {key: value for key, value in seen.items() if key not in SHELL_OWN_VARIABLES} == {
        "PATH": "/usr/bin:/bin",
        "HOME": str(ws.home),
        "TERM": "dumb",
        "CLAUDE_CONFIG_DIR": str(ws.home / ".claude"),
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:41234",
        "ANTHROPIC_API_KEY": MOCK_API_KEY,
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_AUTOUPDATER": "1",
    }


def test_the_process_runs_headless_in_the_replay_project(tmp_path: Path, ws: Workspace) -> None:
    result = launch(
        binary(tmp_path, REPORTING_BINARY), build_env(ws, "/usr/bin:/bin", 41234, None), ws, ["--extra", "x y"], 10
    )

    assert isinstance(result, Exited)
    assert f"ARGS:-p {PROMPT} --output-format stream-json --verbose --extra x y" in result.stdout
    assert f"CWD:{ws.project}" in result.stdout
    assert "STDIN:empty" in result.stdout
    assert result.code == 7
    assert result.stderr == "something on stderr\n"


def test_a_process_that_outlives_the_timeout_is_stopped(tmp_path: Path, ws: Workspace) -> None:
    script = "#!/bin/sh\necho started\nsleep 30 &\nsleep 30\n"
    started = time.monotonic()

    result = launch(binary(tmp_path, script), build_env(ws, "/usr/bin:/bin", 41234, None), ws, [], timeout=0.15)

    assert isinstance(result, TimedOut)
    assert result.stdout == ("started",)
    assert time.monotonic() - started < 10


def test_launch_refuses_an_environment_that_was_not_checked(tmp_path: Path, ws: Workspace) -> None:
    unchecked: Any = {"PATH": "/usr/bin:/bin", "HOME": str(ws.home)}

    with pytest.raises(IsolationError):
        launch(binary(tmp_path, REPORTING_BINARY), unchecked, ws, [], timeout=10)


def test_launch_refuses_an_environment_built_for_another_replay(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        first, second = runs.new("first"), runs.new("second")

        with pytest.raises(IsolationError):
            launch(binary(tmp_path, REPORTING_BINARY), build_env(first, "/usr/bin:/bin", 41234, None), second, [], 10)


def test_launch_refuses_a_binary_it_would_have_to_look_up(ws: Workspace) -> None:
    with pytest.raises(IsolationError):
        launch(Path("claude"), build_env(ws, "/usr/bin:/bin", 41234, None), ws, [], timeout=10)


def test_the_environment_of_a_replay_is_isolated_by_construction(ws: Workspace) -> None:
    assert isinstance(build_env(ws, "/usr/bin:/bin", 41234, None), IsolatedEnv)
    with pytest.raises(IsolationError):
        build_env(ws, "/usr/bin:/bin", 0, None)


def test_build_env_sanitizes_path_and_fails_closed_when_empty(ws: Workspace) -> None:
    raw_path = os.pathsep.join(("", "/usr/bin", "", "/bin", ".", "rel", ""))
    env = build_env(ws, raw_path, 41234, None)
    assert env.vars["PATH"] == f"/usr/bin{os.pathsep}/bin"
    with pytest.raises(IsolationError, match="PATH"):
        build_env(ws, f".{os.pathsep}rel{os.pathsep}", 41234, None)


CALL = ToolCall("toolu_constare_abc123", "Bash", {"command": "git log --format='%h %s'", "description": "probe"})
TOOLS = [{"name": "Bash", "description": "run a command", "input_schema": {"type": "object"}}]
ASKED = {"role": "user", "content": "run the scripted steps"}
ANSWERED = [
    ASKED,
    {"role": "assistant", "content": [{"type": "tool_use", "id": CALL.id, "name": "Bash", "input": {}}]},
    {"role": "user", "content": [{"type": "tool_result", "tool_use_id": CALL.id, "content": "ok"}]},
]


def post(port: int, body: dict[str, Any], path: str = "/v1/messages?beta=true") -> tuple[int, str, str]:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request("POST", path, json.dumps(body), {"content-type": "application/json"})
        response = connection.getresponse()
        return response.status, response.getheader("content-type", ""), response.read().decode()
    finally:
        connection.close()


def events(stream: str) -> list[dict[str, Any]]:
    return [json.loads(line[6:]) for line in stream.splitlines() if line.startswith("data: ")]


def streamed_message(stream: str) -> dict[str, Any]:
    """Assemble the message an Anthropic client would build from a stream of events."""
    blocks: dict[int, dict[str, Any]] = {}
    partial: dict[int, str] = {}
    stop = None
    for event in events(stream):
        if event["type"] == "content_block_start":
            blocks[event["index"]] = dict(event["content_block"])
        elif event["type"] == "content_block_delta" and event["delta"]["type"] == "input_json_delta":
            partial[event["index"]] = partial.get(event["index"], "") + event["delta"]["partial_json"]
        elif event["type"] == "content_block_delta" and event["delta"]["type"] == "text_delta":
            blocks[event["index"]]["text"] += event["delta"]["text"]
        elif event["type"] == "message_delta":
            stop = event["delta"]["stop_reason"]
    for index, text in partial.items():
        blocks[index]["input"] = json.loads(text)
    return {"content": [blocks[index] for index in sorted(blocks)], "stop_reason": stop}


def test_the_model_asks_for_the_scripted_call_first() -> None:
    with ScriptedModel(CALL) as model:
        status, content_type, body = post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})

    assert (status, content_type) == (200, "text/event-stream")
    kinds = [event["type"] for event in events(body)]
    assert (kinds[0], kinds[-1]) == ("message_start", "message_stop")
    assert streamed_message(body) == {
        "content": [{"type": "tool_use", "id": CALL.id, "name": "Bash", "input": dict(CALL.input)}],
        "stop_reason": "tool_use",
    }


def test_the_model_ends_the_turn_once_the_call_was_made() -> None:
    with ScriptedModel(CALL) as model:
        _, _, body = post(model.port, {"stream": True, "tools": TOOLS, "messages": ANSWERED})

    message = streamed_message(body)
    assert message["stop_reason"] == "end_turn"
    assert [block["type"] for block in message["content"]] == ["text"]


def test_the_model_asks_for_nothing_when_no_tools_are_offered() -> None:
    with ScriptedModel(CALL) as model:
        _, _, body = post(model.port, {"stream": True, "messages": [ASKED]})

    assert streamed_message(body)["stop_reason"] == "end_turn"


def test_a_model_without_a_call_only_ends_the_turn() -> None:
    with ScriptedModel(None) as model:
        _, _, body = post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})

    assert streamed_message(body)["stop_reason"] == "end_turn"


def test_the_model_answers_without_streaming_when_asked_to() -> None:
    with ScriptedModel(CALL) as model:
        status, content_type, body = post(model.port, {"tools": TOOLS, "messages": [ASKED]})

    message = json.loads(body)
    assert (status, content_type) == (200, "application/json")
    assert message["stop_reason"] == "tool_use"
    assert message["content"] == [{"type": "tool_use", "id": CALL.id, "name": "Bash", "input": dict(CALL.input)}]


def test_the_model_records_every_request_it_served() -> None:
    with ScriptedModel(CALL) as model:
        assert model.requests == []
        post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})
        post(model.port, {"stream": True, "tools": TOOLS, "messages": ANSWERED})
        post(model.port, {"messages": [ASKED]}, path="/v1/messages/count_tokens")

    assert [(request.path, request.had_tools, request.step) for request in model.requests] == [
        ("/v1/messages", True, 0),
        ("/v1/messages", True, 1),
        ("/v1/messages/count_tokens", False, 0),
    ]


def test_each_model_listens_on_its_own_loopback_port() -> None:
    with ScriptedModel(CALL) as first, ScriptedModel(CALL) as second:
        assert first.port != second.port
        assert post(first.port, {"messages": [ASKED]})[0] == 200

    with pytest.raises(OSError):
        post(first.port, {"messages": [ASKED]})


def _uses_message(*ids: str) -> list[dict[str, Any]]:
    blocks = [{"type": "tool_use", "id": cid, "name": "Bash", "input": {}} for cid in ids]
    return [ASKED, {"role": "assistant", "content": blocks}]


def test_the_model_serves_batched_turns_and_tracks_gate_records_per_turn(ws: Workspace) -> None:
    calls = [ToolCall(f"toolu_constare_{i}", "Bash", {"command": f"echo {i}"}) for i in range(9)]
    with ScriptedModel(calls, turn_size=7) as model:
        _, _, first_turn = post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})
        answered_seven = [
            ASKED,
            {
                "role": "assistant",
                "content": [{"type": "tool_use", "id": c.id, "name": c.name, "input": {}} for c in calls[:7]],
            },
            {
                "role": "user",
                "content": [{"type": "tool_result", "tool_use_id": c.id, "content": "ok"} for c in calls[:7]],
            },
        ]
        _, _, second_turn = post(model.port, {"stream": True, "tools": TOOLS, "messages": answered_seven})

    assert [b["id"] for b in streamed_message(first_turn)["content"]] == [c.id for c in calls[:7]]
    assert [b["id"] for b in streamed_message(second_turn)["content"]] == [c.id for c in calls[7:]]

    gate = install_gate(ws, [])
    with ScriptedModel(calls[:2], turn_size=1, gate=gate) as model:
        post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})
        (gate.records / "rec00001").write_text("ran\nhook-0", encoding="utf-8")
        (gate.records / "rec00001.status").write_text("0\n", encoding="utf-8")
        post(model.port, {"stream": True, "tools": TOOLS, "messages": _uses_message(calls[0].id)})
        (gate.records / "rec00002").write_text("ran\nhook-1", encoding="utf-8")
        (gate.records / "rec00002.status").write_text("2\n", encoding="utf-8")
        post(model.port, {"stream": True, "tools": TOOLS, "messages": _uses_message(calls[0].id, calls[1].id)})
        model.finish_gates()

    assert [r.exit_code for r in model.turn_gates[0]] == [0]
    assert [r.exit_code for r in model.turn_gates[1]] == [2]


def test_launch_process_non_positive_timeout_does_not_spawn(tmp_path: Path, ws: Workspace) -> None:
    canary = ws.project / "ran.txt"
    script = binary(tmp_path, f"#!/bin/sh\ntouch {canary}\n")

    assert _launch_process([str(script)], {"PATH": "/usr/bin:/bin"}, ws.project, timeout=0) == TimedOut((), "")
    assert _launch_process([str(script)], {"PATH": "/usr/bin:/bin"}, ws.project, timeout=-1) == TimedOut((), "")
    assert not canary.exists()

@pytest.mark.skipif(shutil.which("setsid") is None, reason="needs the setsid command")
def test_launch_process_preserves_output_and_reaps_when_kill_grace_expires(tmp_path: Path, ws: Workspace) -> None:
    script = binary(tmp_path, "#!/bin/sh\necho started\nsetsid sleep 30 &\nwait\n")
    started = time.monotonic()

    result = _launch_process([str(script)], {"PATH": "/usr/bin:/bin"}, ws.project, timeout=0.15, kill_grace=0.1)

    assert isinstance(result, TimedOut)
    assert result.stdout == ("started",)
    assert time.monotonic() - started < 5


def test_launch_process_cleans_up_on_base_exception(
    tmp_path: Path, ws: Workspace, monkeypatch: pytest.MonkeyPatch
) -> None:
    killed: list[int] = []
    orig_popen = subprocess.Popen
    created: list[subprocess.Popen[str]] = []

    def tracking_popen(*args: Any, **kwargs: Any) -> subprocess.Popen[str]:
        proc = orig_popen(*args, **kwargs)
        created.append(proc)
        def interrupt(*c_args: Any, **c_kwargs: Any) -> tuple[str, str]:
            del c_args, c_kwargs
            raise KeyboardInterrupt()

        monkeypatch.setattr(proc, "communicate", interrupt)
        return proc

    def track_killpg(pid: int, sig: int) -> None:
        del sig
        killed.append(pid)
        raise ProcessLookupError()

    monkeypatch.setattr(subprocess, "Popen", tracking_popen)
    monkeypatch.setattr(os, "killpg", track_killpg)
    script = binary(tmp_path, "#!/bin/sh\nsleep 30\n")

    with pytest.raises(KeyboardInterrupt):
        _launch_process([str(script)], {"PATH": "/usr/bin:/bin"}, ws.project, timeout=5)

    assert len(created) == 1
    proc = created[0]
    assert killed == [proc.pid]
    assert proc.stdout is None or proc.stdout.closed
    assert proc.stderr is None or proc.stderr.closed


def test_launch_revalidates_project_and_env_invariants(tmp_path: Path, ws: Workspace) -> None:
    outside = tmp_path / "outside"
    outside.mkdir()
    script = binary(tmp_path, REPORTING_BINARY)
    env = build_env(ws, "/usr/bin:/bin", 41234, None)

    escaped_ws = replace(ws, project=outside)
    with pytest.raises(IsolationError, match="workspace project"):
        launch(script, env, escaped_ws, [], timeout=5)

    root_project_ws = replace(ws, project=ws.root)
    with pytest.raises(IsolationError, match="workspace project"):
        launch(script, env, root_project_ws, [], timeout=5)

    # Simulate TOCTOU: replace ws.home with symlink pointing outside ws.root after build_env
    original_home = ws.home
    moved_home = tmp_path / "moved-home"
    original_home.rename(moved_home)
    original_home.symlink_to(outside)
    try:
        with pytest.raises(IsolationError, match="HOME"):
            launch(script, env, ws, [], timeout=5)
    finally:
        original_home.unlink()
        moved_home.rename(original_home)


def test_scripted_model_validates_turn_size_and_freezes_tool_call_input() -> None:
    raw = {"command": "echo hi"}
    call = ToolCall("toolu_1", "Bash", raw)
    raw["command"] = "mutated"
    assert call.input["command"] == "echo hi"
    with pytest.raises(TypeError):
        call.input["command"] = "nope"  # type: ignore[index]

    with pytest.raises(ValueError, match="turn_size"):
        ScriptedModel(call, turn_size=0)
    with pytest.raises(ValueError, match="turn_size"):
        ScriptedModel(call, turn_size=False)


def _raw_http(port: int, payload: bytes) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=5) as sock:
        sock.sendall(payload)
        chunks = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
        return b"".join(chunks)


def test_scripted_model_http_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(process_mod, "HANDLER_TIMEOUT", 0.2)
    with ScriptedModel(CALL) as model:
        with pytest.raises(RuntimeError, match="already running"):
            model.__enter__()

        for headers in (
            b"Content-Length: abc\r\n",
            b"Content-Length: -1\r\n",
            b"Content-Length: 2\r\nContent-Length: 2\r\n",
            b"Content-Length: 2\r\nTransfer-Encoding: chunked\r\n",
        ):
            resp = _raw_http(model.port, b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n" + headers + b"\r\n{}")
            assert resp.startswith(b"HTTP/1.1 400 ")

        oversized = _raw_http(
            model.port,
            f"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {17 * 1024 * 1024}\r\n\r\n".encode(),
        )
        assert oversized.startswith(b"HTTP/1.1 413 ")

        body = json.dumps({"tools": TOOLS, "messages": [ASKED]}).encode()
        chunked_req = (
            b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\n"
            b"Connection: close\r\nTransfer-Encoding: chunked\r\n\r\n"
            + f"{len(body):x}\r\n".encode()
            + body
            + b"\r\n0\r\n\r\n"
        )
        assert _raw_http(model.port, chunked_req).startswith(b"HTTP/1.1 200 ")

        assert post(model.port, {"messages": [ASKED]}, path="/v1/unknown")[0] == 404

        status, content_type, raw_json = post(model.port, {"stream": "false", "model": None, "messages": [ASKED]})
        assert (status, content_type) == (200, "application/json")
        assert json.loads(raw_json)["model"] == "constare-scripted"

        with socket.create_connection(("127.0.0.1", model.port), timeout=5) as sock:
            sock.sendall(b"POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n{")
            assert sock.recv(4096) == b""

    assert [req.path for req in model.requests] == ["/v1/messages", "/v1/messages"]


def test_scripted_model_waits_for_ran_gate_status_without_duplicating(ws: Workspace) -> None:
    calls = [ToolCall("toolu_0", "Bash", {"command": "echo 0"}), ToolCall("toolu_1", "Bash", {"command": "echo 1"})]
    gate = install_gate(ws, [])
    with ScriptedModel(calls, turn_size=1, gate=gate) as model:
        post(model.port, {"stream": True, "tools": TOOLS, "messages": [ASKED]})
        (gate.records / "rec00001").write_text("ran\nhook-0", encoding="utf-8")
        # Next request arrives before rec00001.status exists
        post(model.port, {"stream": True, "tools": TOOLS, "messages": _uses_message(calls[0].id)})
        assert model.turn_gates.get(0, ()) == ()
        (gate.records / "rec00001.status").write_text("3\n", encoding="utf-8")
        model.finish_gates()

    assert model.turn_gates[1] == (process_mod.GateRecord("hook-0", ran=True, exit_code=3),)
