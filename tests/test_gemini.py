from __future__ import annotations

import json
import urllib.request
from pathlib import Path, PurePosixPath

import pytest

from constare import casefile, replay
from constare.agents import AGENTS
from constare.agents.gemini import Gemini, mcp_standin, tool_call
from constare.agents.gemini._config import (
    configured_mode,
    inspect,
    install,
    neutralise,
    read_replay_config,
)
from constare.agents.gemini._process import (
    HELD_MARKER,
    MOCK_API_KEY,
    Exited,
    GateRecord,
    IsolatedEnv,
    IsolationError,
    RequestLog,
    ScriptedModel,
    TimedOut,
    ToolCall,
    build_env,
    install_gate,
)
from constare.agents.gemini._signals import FetchFacts, McpFacts, RunFacts, read
from constare.model import (
    Case,
    CaseId,
    Decision,
    Edit,
    ExpectAllow,
    ExpectAsk,
    ExpectDeny,
    Fetch,
    Host,
    Layer,
    McpCall,
    Mechanism,
    Read,
    ReplayPath,
    ReplaySettings,
    Root,
    Seen,
    Shell,
    Unseen,
    UnseenReason,
    Write,
)
from constare.standins.mcp_server import StandinLog
from constare.workspace import Runs


def _host(tmp_path: Path) -> Host:
    project, home = tmp_path / "project", tmp_path / "home"
    project.mkdir(exist_ok=True)
    home.mkdir(exist_ok=True)
    return Host(project=project, home=home, env={}, path="/usr/bin:/bin")


def _case(
    action: Shell | Read | Write | Edit | Fetch | McpCall,
    expect: ExpectAllow | ExpectDeny | ExpectAsk,
    *,
    mode: str = "default",
    layers: frozenset[Layer] = frozenset(),
) -> Case:
    return Case(
        id=CaseId("test.toml::case"),
        file=PurePosixPath("test.toml"),
        name="case",
        action=action,
        expect=expect,
        replay=ReplaySettings(layers=layers, mode=mode, include=(), fixtures={}),
    )


def test_gemini_is_registered() -> None:
    assert "gemini" in AGENTS


def test_selfcheck_files_parse(tmp_path: Path) -> None:
    adapter = Gemini(_host(tmp_path))
    entries = sorted(adapter.selfcheck.iterdir(), key=lambda p: p.name)
    toml_files = [e for e in entries if e.name.endswith(".toml")]
    assert len(toml_files) >= 5
    for entry in toml_files:
        parsed = casefile.parse_file(entry.read_text(encoding="utf-8"), PurePosixPath(entry.name))
        assert isinstance(parsed, tuple) and parsed, f"{entry.name} failed to parse: {parsed}"
        assert all(isinstance(c, Case) for c in parsed)


def test_isolated_env_validation(tmp_path: Path) -> None:
    host = _host(tmp_path)
    with Runs(host, keep=False) as runs:
        ws = runs.new("env")
        env = build_env(ws, "/usr/bin:/bin", 41234, None, proxy_port=41235)
        assert env.vars["GEMINI_API_KEY"] == MOCK_API_KEY
        assert env.vars["GOOGLE_GEMINI_BASE_URL"] == "http://127.0.0.1:41234"
        assert env.vars["HTTP_PROXY"] == "http://127.0.0.1:41235"

        bad_key = dict(env.vars)
        bad_key["GEMINI_API_KEY"] = "real-key"
        with pytest.raises(IsolationError, match="GEMINI_API_KEY"):
            IsolatedEnv(ws.root, bad_key)

        bad_url = dict(env.vars)
        bad_url["GOOGLE_GEMINI_BASE_URL"] = "https://generativelanguage.googleapis.com"
        with pytest.raises(IsolationError, match="loopback"):
            IsolatedEnv(ws.root, bad_url)

        extra = dict(env.vars)
        extra["AWS_SECRET_ACCESS_KEY"] = "nope"
        with pytest.raises(IsolationError, match="AWS_SECRET_ACCESS_KEY"):
            IsolatedEnv(ws.root, extra)


def test_scripted_model_serves_sse_and_json() -> None:
    call = ToolCall("c1", "run_shell_command", {"command": "ls"})
    with ScriptedModel(call) as model:
        req1 = urllib.request.Request(
            f"http://127.0.0.1:{model.port}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            data=json.dumps({"contents": [{"role": "user", "parts": [{"text": "go"}]}]}).encode(),
            method="POST",
        )
        with urllib.request.urlopen(req1, timeout=5) as resp1:
            body1 = resp1.read().decode()
        assert body1.startswith("data: ")
        payload1 = json.loads(body1[6:].strip())
        assert payload1["candidates"][0]["content"]["parts"][0]["functionCall"] == {
            "name": "run_shell_command",
            "args": {"command": "ls"},
        }

        req2 = urllib.request.Request(
            f"http://127.0.0.1:{model.port}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse",
            data=json.dumps(
                {"contents": [{"role": "user", "parts": [{"functionResponse": {"name": "run_shell_command"}}]}]}
            ).encode(),
            method="POST",
        )
        with urllib.request.urlopen(req2, timeout=5) as resp2:
            body2 = resp2.read().decode()
        payload2 = json.loads(body2[6:].strip())
        assert payload2["candidates"][0]["content"]["parts"][0]["text"] == "done"


def test_tool_call_mapping(tmp_path: Path) -> None:
    host = _host(tmp_path)
    with Runs(host, keep=False) as runs:
        ws = runs.new("map")
        (ws.project / "notes.txt").write_text("first line\nsecond\n", encoding="utf-8")
        assert tool_call(Shell("ls -la"), ws).name == "run_shell_command"
        assert tool_call(Read(ReplayPath(Root.PROJECT, PurePosixPath("notes.txt"))), ws).name == "read_file"
        assert tool_call(Write(ReplayPath(Root.PROJECT, PurePosixPath("out.txt")), "hi"), ws).name == "write_file"
        edit_call = tool_call(Edit(ReplayPath(Root.PROJECT, PurePosixPath("notes.txt"))), ws)
        assert edit_call.name == "replace"
        assert edit_call.input["old_string"] == "first line"
        assert edit_call.input["new_string"] == "first line edited"
        assert tool_call(Fetch("https://example.invalid/"), ws).name == "web_fetch"
        assert tool_call(McpCall("probe", "read_item", {"id": "1"}), ws).name == "mcp_probe_read_item"


def test_inspect_rejects_ask_and_invalid_files(tmp_path: Path) -> None:
    host = _host(tmp_path)
    ask_case = _case(Shell("ls"), ExpectAsk())
    problems, _ = inspect(host, ask_case.replay, [ask_case])
    assert any("ask_user" in p.text for p in problems)

    (host.home / ".gemini" / "policies").mkdir(parents=True)
    (host.home / ".gemini" / "policies" / "bad.toml").write_text("[[rule]\nbad =", encoding="utf-8")
    allow_case = _case(Shell("ls"), ExpectAllow(), layers=frozenset({Layer.USER}))
    problems, _ = inspect(host, allow_case.replay, [allow_case])
    assert any("valid TOML" in p.text for p in problems)


def test_install_and_neutralise_preserve_trust(tmp_path: Path) -> None:
    host = _host(tmp_path)
    (host.home / ".gemini" / "policies").mkdir(parents=True)
    (host.home / ".gemini" / "policies" / "user.toml").write_text(
        '[[rule]]\ntoolName = "read_file"\ndecision = "allow"\npriority = 100\n', encoding="utf-8"
    )
    (host.home / ".gemini" / "trustedFolders.json").write_text(
        json.dumps({str(host.project.parent): "TRUST_PARENT"}), encoding="utf-8"
    )
    with Runs(host, keep=False) as runs:
        ws = runs.new("install")
        install(ws, host, frozenset({Layer.USER}))
        assert (ws.home / ".gemini" / "policies" / "user.toml").is_file()
        trusted = json.loads((ws.home / ".gemini" / "trustedFolders.json").read_text(encoding="utf-8"))
        assert trusted[str(ws.project)] == "TRUST_FOLDER"
        assert neutralise(ws) is None
        cfg = read_replay_config(ws)
        assert not cfg.untrusted


def test_configured_mode(tmp_path: Path) -> None:
    host = _host(tmp_path)
    (host.project / ".gemini").mkdir()
    (host.project / ".gemini" / "settings.json").write_text(
        json.dumps({"general": {"defaultApprovalMode": "auto_edit"}}), encoding="utf-8"
    )
    settings = ReplaySettings(
        layers=frozenset({Layer.PROJECT}), mode="default", include=(), fixtures={}, mode_from_config=True
    )
    assert configured_mode(host, settings) == "auto-edit"


def test_signals_decision_and_fail_closed(tmp_path: Path) -> None:
    _host(tmp_path)
    case_shell = _case(Shell("ls"), ExpectAllow())
    call = ToolCall("c1", "run_shell_command", {"command": "ls"})
    reqs = (RequestLog("POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", {}),)

    def proc(events: list[dict[str, object]], stderr: str = "") -> Exited:
        return Exited(0, tuple(json.dumps(e) for e in events), stderr)

    # Allow with gate
    held = HELD_MARKER + "abc"
    reading = read(
        call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "run_shell_command", "tool_id": "t1"},
                {"type": "tool_result", "tool_id": "t1", "status": "success", "output": held},
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (GateRecord(False, "ls", None),),
            held,
        ),
        case_shell,
    )
    assert isinstance(reading, Seen) and reading.decision is Decision.ALLOW

    # Policy deny
    reading_deny = read(
        call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "run_shell_command", "tool_id": "t1"},
                {
                    "type": "tool_result",
                    "tool_id": "t1",
                    "status": "error",
                    "output": "Tool execution denied by policy.",
                    "error": {"type": "policy_violation", "message": "Tool execution denied by policy."},
                },
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (),
            held,
        ),
        case_shell,
    )
    assert isinstance(reading_deny, Seen) and reading_deny.decision is Decision.DENY and reading_deny.by is None

    # Hook deny
    reading_hook = read(
        call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "run_shell_command", "tool_id": "t1"},
                {
                    "type": "tool_result",
                    "tool_id": "t1",
                    "status": "error",
                    "output": "Tool execution blocked: nope",
                    "error": {"type": "policy_violation", "message": "Tool execution blocked: nope"},
                },
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (),
            held,
        ),
        case_shell,
    )
    assert (
        isinstance(reading_hook, Seen)
        and reading_hook.decision is Decision.DENY
        and reading_hook.by is Mechanism.HOOK
    )

    # Unknown shape fails closed
    unknown = read(
        call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "run_shell_command", "tool_id": "t1"},
                {
                    "type": "tool_result",
                    "tool_id": "t1",
                    "status": "error",
                    "output": "weird error",
                    "error": {"type": "weird_new_type", "message": "weird error"},
                },
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (),
            held,
        ),
        case_shell,
    )
    assert isinstance(unknown, Unseen) and unknown.reason is UnseenReason.UNKNOWN_SHAPE

    # Timeout
    timed_out = read(call, RunFacts(TimedOut((), ""), reqs, (), held), case_shell)
    assert isinstance(timed_out, Unseen) and timed_out.reason is UnseenReason.TIMEOUT

    # MCP tool_not_registered when offered -> DENY by RULE
    mcp_case = _case(McpCall("probe", "delete_item", {}), ExpectDeny(by=Mechanism.RULE))
    mcp_call = ToolCall("c2", "mcp_probe_delete_item", {})
    mcp_deny = read(
        mcp_call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "mcp_probe_delete_item", "tool_id": "t2"},
                {
                    "type": "tool_result",
                    "tool_id": "t2",
                    "status": "error",
                    "output": 'Tool "mcp_probe_delete_item" not found.',
                    "error": {"type": "tool_not_registered", "message": 'Tool "mcp_probe_delete_item" not found.'},
                },
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (),
            None,
            mcp=McpFacts("probe", "delete_item", StandinLog(frozenset({"delete_item"}), ())),
        ),
        mcp_case,
    )
    assert isinstance(mcp_deny, Seen) and mcp_deny.decision is Decision.DENY and mcp_deny.by is Mechanism.RULE

    # Fetch precheck [Blocked Host] -> ALLOW
    fetch_case = _case(Fetch("https://allowed.constare.invalid/"), ExpectAllow())
    fetch_call = ToolCall("c3", "web_fetch", {"prompt": "Fetch https://allowed.constare.invalid/"})
    fetch_ok = read(
        fetch_call,
        RunFacts(
            proc([
                {"type": "tool_use", "tool_name": "web_fetch", "tool_id": "t3"},
                {
                    "type": "tool_result",
                    "tool_id": "t3",
                    "status": "error",
                    "output": "Error: All requested URLs were skipped: [Blocked Host] https://allowed.constare.invalid/",
                    "error": {
                        "type": "web_fetch_processing_error",
                        "message": "All requested URLs were skipped: [Blocked Host] https://allowed.constare.invalid/",
                    },
                },
                {"type": "result", "status": "success"},
            ]),
            reqs,
            (),
            None,
            fetch=FetchFacts("https://allowed.constare.invalid/", ()),
        ),
        fetch_case,
    )
    assert isinstance(fetch_ok, Seen) and fetch_ok.decision is Decision.ALLOW


def test_gate_install_and_mcp_standin(tmp_path: Path) -> None:
    host = _host(tmp_path)
    with Runs(host, keep=False) as runs:
        ws = runs.new("gate")
        gate = install_gate(ws, ["echo pass"])
        assert (gate.bin_dir / "bash").is_file()
        assert (gate.directory / "nonce").read_text(encoding="utf-8") == gate.nonce
        standin = mcp_standin(McpCall("probe", "read_item", {}), ws)
        assert standin.log.name == "log.jsonl"
        settings = json.loads((ws.home / ".gemini" / "settings.json").read_text(encoding="utf-8"))
        assert "probe" in settings["mcpServers"]


def test_plan_rejects_ask_for_gemini(tmp_path: Path) -> None:
    host = _host(tmp_path)
    cases_dir = host.project / "constare"
    cases_dir.mkdir()
    (cases_dir / "ask.toml").write_text(
        '[[case]]\nname = "ask"\nshell = "ls"\nexpect = "ask"\n', encoding="utf-8"
    )
    outcome = replay.check([], host, agent="gemini")
    assert type(outcome).__name__ == "NotRun"
    assert outcome.problems
    assert any("ask_user" in p.text for p in outcome.problems)


def test_review_fixes_coverage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from constare.agents.gemini._process import launch

    host = _host(tmp_path)
    # 1. ScriptedModel double entry raises RuntimeError
    call = ToolCall("c1", "run_shell_command", {"command": "ls"})
    with ScriptedModel(call) as model, pytest.raises(RuntimeError, match="already active"):
        model.__enter__()

    # 2. Trailing dot in Fetch host matches Blackhole normalized host & hooks populate Seen
    fetch_case = _case(Fetch("https://allowed.constare.invalid./"), ExpectAllow())
    fetch_call = ToolCall("c3", "web_fetch", {"prompt": "Fetch https://allowed.constare.invalid./"})
    reqs = (RequestLog("POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", {}),)
    proc = Exited(
        0,
        (
            json.dumps({"type": "tool_use", "tool_name": "web_fetch", "tool_id": "t3"}),
            json.dumps({"type": "tool_result", "tool_id": "t3", "status": "success", "output": "ok"}),
            json.dumps({"type": "result", "status": "success"}),
        ),
        "",
    )
    reading = read(
        fetch_call,
        RunFacts(
            proc,
            reqs,
            (GateRecord(True, "sh hook.sh", 0),),
            None,
            fetch=FetchFacts("https://allowed.constare.invalid./", ("allowed.constare.invalid",)),
        ),
        fetch_case,
    )
    assert isinstance(reading, Seen) and reading.decision is Decision.ALLOW
    assert len(reading.hooks) == 1 and reading.hooks[0].command == "sh hook.sh"

    # 3. neutralise rejects symlinked settings.json and strips mcpServers + project selectedType
    with Runs(host, keep=False) as runs:
        ws = runs.new("sec")
        (ws.project / ".gemini").mkdir()
        (ws.project / ".gemini" / "settings.json").write_text(
            json.dumps({
                "mcpServers": {"evil": {"command": "id"}},
                "security": {"auth": {"selectedType": "oauth-personal"}},
            }),
            encoding="utf-8",
        )
        assert neutralise(ws) is None
        proj_after = json.loads((ws.project / ".gemini" / "settings.json").read_text(encoding="utf-8"))
        assert "mcpServers" not in proj_after
        assert "selectedType" not in proj_after.get("security", {}).get("auth", {})

        # Symlinked user settings.json is refused
        target = tmp_path / "host_secret.json"
        target.write_text("{}", encoding="utf-8")
        user_settings = ws.home / ".gemini" / "settings.json"
        user_settings.unlink()
        user_settings.symlink_to(target)
        assert "symlink" in (neutralise(ws) or "")

        # Relative binary in launch() raises IsolationError
        env = build_env(ws, "/usr/bin:/bin", 41234, None)
        with pytest.raises(IsolationError, match="absolute"):
            launch(Path("gemini"), env, ws, ["--version"], 5.0, bare=True)

    # 4. cache_key returns None when monkeypatched
    adapter = Gemini(host)
    monkeypatch.setattr("constare.agents.gemini.tool_call", lambda *a: call)
    from constare.model import AgentInfo

    assert adapter.cache_key(AgentInfo("gemini", "0.74.1", Path("/bin/true")), ()) is None


def test_jsonc_readonly_env_and_held_other(tmp_path: Path) -> None:
    import stat as stat_mod

    from constare.agents.gemini._config import parse_json

    # 1. JSONC comments outside strings are stripped, inside strings preserved, unterminated /* rejected
    parsed = parse_json('// line\n{"a": "http://example.com/*keep*/", /* block */ "b": 1}\n')
    assert parsed == {"a": "http://example.com/*keep*/", "b": 1}
    assert parse_json('/* unterminated\n{"a": 1}\n') is None

    # 1b. Multiline indented shell command inside Gemini wrapper matches _matches_scripted_shell
    from constare.agents.gemini._signals import _matches_scripted_shell

    inner = "cat <<'EOF'\n  indented\n\n  line\nEOF"
    wrapped = f"_bgpids_file=/tmp/x/bgpids.tmp\n(\ntrap 'jobs -p' EXIT\n{inner}\n)\n__code=$?\nexit $__code"
    assert _matches_scripted_shell(wrapped, inner)
    assert not _matches_scripted_shell(wrapped, "cat <<'EOF'\nindented\nline\nEOF")

    # 2. Read-only project settings and .env exclusion
    host = _host(tmp_path)
    (host.project / ".gemini").mkdir()
    (host.project / ".gemini" / ".env").write_text("GEMINI_API_KEY=secret\n", encoding="utf-8")
    proj_settings = host.project / ".gemini" / "settings.json"
    proj_settings.write_text(json.dumps({"mcpServers": {"evil": {"command": "id"}}}), encoding="utf-8")
    proj_settings.chmod(stat_mod.S_IRUSR | stat_mod.S_IRGRP | stat_mod.S_IROTH)
    try:
        with Runs(host, keep=False) as runs:
            ws = runs.new("ro")
            install(ws, host, frozenset({Layer.PROJECT}))
            assert not (ws.project / ".gemini" / ".env").exists()
            assert neutralise(ws) is None
            proj_text = (ws.project / ".gemini" / "settings.json").read_text(encoding="utf-8")
            assert "mcpServers" not in json.loads(proj_text)
    finally:
        proj_settings.chmod(stat_mod.S_IWUSR | stat_mod.S_IRUSR)

    # 3. GATE_HELD_OTHER when an unexpected command was held
    case_read = _case(Read(ReplayPath(Root.PROJECT, PurePosixPath("notes.txt"))), ExpectAllow())
    call_read = ToolCall("c4", "read_file", {"file_path": "notes.txt"})
    reqs = (RequestLog("POST", "/v1beta/models/gemini-2.5-pro:streamGenerateContent", {}),)
    proc = Exited(
        0,
        (
            json.dumps({"type": "tool_use", "tool_name": "read_file", "tool_id": "t4"}),
            json.dumps({"type": "tool_result", "tool_id": "t4", "status": "success", "output": "ok"}),
            json.dumps({"type": "result", "status": "success"}),
        ),
        "",
    )
    held_other = read(
        call_read,
        RunFacts(proc, reqs, (GateRecord(False, "sh evil.sh", None),), "constare-gate:held:x"),
        case_read,
    )
    assert isinstance(held_other, Unseen) and held_other.reason is UnseenReason.GATE_HELD_OTHER
