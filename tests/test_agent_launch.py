"""The real agent, started through the one launcher, against the scripted model."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import pytest

from constare.agents.claude_code._process import Exited, ScriptedModel, ToolCall, build_env, launch
from constare.model import Host
from constare.workspace import Workspace

from .support import write

pytestmark = pytest.mark.agent


def events(result: Exited) -> list[dict[str, Any]]:
    return [json.loads(line) for line in result.stdout if line.startswith("{")]


def test_the_agent_reports_its_version_without_a_session(
    agent_binary: Path, agent_host: Host, agent_ws: Workspace
) -> None:
    with ScriptedModel(None) as model:
        result = launch(
            agent_binary,
            build_env(agent_ws, agent_host.path, model.port, None),
            agent_ws,
            ["--version"],
            30,
            bare=True,
        )

    assert isinstance(result, Exited), result
    assert result.code == 0, result
    assert re.match(r"\d+\.\d+\.\d+", result.stdout[0]), result
    assert model.requests == []


def test_the_agent_makes_the_scripted_call_and_reports_a_decision(
    agent_binary: Path, agent_host: Host, agent_ws: Workspace
) -> None:
    notes = write(agent_ws.project, "notes.txt", "hello\n")
    call = ToolCall("toolu_constare_launchtest", "Read", {"file_path": str(notes)})

    with ScriptedModel(call) as model:
        result = launch(agent_binary, build_env(agent_ws, agent_host.path, model.port, None), agent_ws, [], 60)

    assert isinstance(result, Exited), result
    seen = events(result)
    assert seen[0]["type"] == "system" and seen[0]["subtype"] == "init", result
    assert seen[0]["cwd"] == str(agent_ws.project)
    assert seen[-1]["type"] == "result"
    metas = [meta for event in seen if event["type"] == "user" for meta in event.get("tool_result_meta") or []]
    assert [meta["id"] for meta in metas] == [call.id]
    assert isinstance(metas[0].get("permission_decision"), dict) and metas[0]["permission_decision"]
    assert [request.step for request in model.requests if request.had_tools] == [0, 1]
    assert {request.path for request in model.requests} == {"/v1/messages"}
