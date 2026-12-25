"""Claude Code adapter using scripted loopback Messages API replays."""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import secrets
import shlex
import shutil
import sys
from collections.abc import Iterator, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, fields, is_dataclass, replace
from enum import Enum
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path, PurePath
from typing import Any, ClassVar, assert_never

from ...model import (
    JSON,
    Action,
    AgentInfo,
    Case,
    Decision,
    Edit,
    Fetch,
    Host,
    Layer,
    McpCall,
    Mechanism,
    Note,
    Problem,
    Read,
    Reading,
    ReplaySettings,
    Seen,
    Shell,
    Unseen,
    UnseenReason,
    Write,
)
from ...standins import mcp_server
from ...standins.network import Blackhole
from ...version import __version__
from ...workspace import Workspace
from . import _config, _process, _signals

BINARY = "claude"
PROBE_TIMEOUT = 30.0
VERSION = re.compile(r"\d+(?:\.\d+)+[\w.+-]*")
MODES = _config.MODES
DESCRIPTION = "constare replay"
EDIT_SUFFIX = " edited"
MCP_NAME = re.compile(r"(?!.*__)[A-Za-z0-9_-]+")

_CLAUDE_SOURCES = ("__init__.py", "_config.py", "_process.py", "_signals.py")
_STANDIN_SOURCES = ("mcp_server.py", "network.py")
_SOURCE_HASHES: dict[Path, tuple[tuple[int, int, int, int], str]] = {}


def _resource_hash(resource: Traversable) -> str:
    if not isinstance(resource, Path):
        return hashlib.sha256(resource.read_bytes()).hexdigest()
    st = resource.stat()
    sig = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    if (cached := _SOURCE_HASHES.get(resource)) is not None and cached[0] == sig:
        return cached[1]
    digest = hashlib.sha256(resource.read_bytes()).hexdigest()
    _SOURCE_HASHES[resource] = (sig, digest)
    return digest


def _sort_key(part: object) -> tuple[bool, str, str]:
    return (part is not None, type(part).__name__, "" if part is None else str(part))


def _encode_table(table: Mapping[_signals.MetaKey, tuple[Decision, Mechanism | None]]) -> list[Any]:
    rows = ([list(k), [v[0].value, v[1].value if v[1] is not None else None]] for k, v in table.items())
    return sorted(rows, key=lambda row: [_sort_key(part) for part in row[0]])


def _valid_mcp(action: McpCall) -> bool:
    return bool(MCP_NAME.fullmatch(action.server) and MCP_NAME.fullmatch(action.tool))


def _json_events(stdout: Sequence[str], needle: str) -> Iterator[dict[str, Any]]:
    for line in stdout:
        if needle in line:
            try:
                event = json.loads(line)
            except ValueError:
                continue
            if isinstance(event, dict):
                yield event


class ClaudeCode:
    id: ClassVar[str] = "claude-code"
    selfcheck: ClassVar[Traversable] = files(__package__) / "selfcheck"

    def __init__(self, host: Host) -> None:
        self._host = host
        self._binary: Path | None = None

    def host_files(self) -> tuple[Path, ...]:
        found = shutil.which(BINARY, path=self._host.path)
        user = _config.user_config_dir(self._host)
        binary = (Path(os.path.abspath(found)),) if found is not None else ()
        return (*binary, user / _config.USER_SETTINGS, user / _config.USER_HOOKS_DIR)

    def probe(self, ws: Workspace) -> AgentInfo | Problem:
        found = shutil.which(BINARY, path=self._host.path)
        if found is None:
            return Problem(self.id, f"the {BINARY} binary was not found on PATH")
        binary = Path(os.path.realpath(found))
        env = _process.build_env(ws, self._host.path, 1, None)
        result = _process.launch(binary, env, ws, ["--version"], PROBE_TIMEOUT, bare=True)
        version = VERSION.match(result.stdout[0]) if result.stdout else None
        if not isinstance(result, _process.Exited) or result.code != 0 or version is None:
            return Problem(self.id, f"{binary} did not report its version")
        self._binary = binary
        return AgentInfo(self.id, version.group(), binary)

    def cache_key(self, info: AgentInfo, probes: Sequence[Case]) -> str | None:
        """Fingerprint binary, sources, signal tables, managed settings, and probes; None if patched."""
        if (
            mcp_standin is not _ORIG_MCP_STANDIN or tool_call is not _ORIG_TOOL_CALL
            or mode_args is not _ORIG_MODE_ARGS or in_expected_mode is not _ORIG_IN_EXPECTED_MODE
            or _process.ScriptedModel is not _ORIG_SCRIPTED_MODEL or Blackhole is not _ORIG_BLACKHOLE
            or not __package__ or not mcp_server.__package__
        ):
            return None
        try:
            binary = Path(os.path.realpath(info.binary))
            st = binary.stat()
            pkg, standins_pkg = files(__package__), files(mcp_server.__package__)
            gate_hash = _resource_hash(pkg.joinpath("gate.sh"))
            sources = {
                **{f"claude_code/{n}": _resource_hash(pkg.joinpath(n)) for n in _CLAUDE_SOURCES},
                **{f"standins/{n}": _resource_hash(standins_pkg.joinpath(n)) for n in _STANDIN_SOURCES},
            }
        except OSError:
            return None
        try:
            managed_bytes: bytes | None = _config.MANAGED_SETTINGS.read_bytes()
        except FileNotFoundError:
            managed_bytes = None
        except OSError:
            return None
        payload = {
            "constare": __version__,
            "python": sys.executable,
            "path": self._host.path,
            "agent": [info.id, info.version, str(binary), st.st_size, st.st_mtime_ns],
            "gate": gate_hash,
            "sources": sources,
            "managed_settings": "absent" if managed_bytes is None else hashlib.sha256(managed_bytes).hexdigest(),
            "modes": sorted(MODES.items()),
            "description": DESCRIPTION,
            "edit_suffix": EDIT_SUFFIX,
            "mcp_name": MCP_NAME.pattern,
            "trust_warning": _signals.TRUST_WARNING,
            "fetch_precheck_host": _signals.FETCH_PRECHECK_HOST,
            "table": _encode_table(_signals.TABLE),
            "sandboxed": _encode_table(_signals.SANDBOXED),
            "asked_by": sorted(
                ([k, v.value if v is not None else None] for k, v in _signals.ASKED_BY.items()),
                key=lambda row: (_sort_key(row[0]), _sort_key(row[1])),
            ),
            "built_in": sorted(_signals.BUILT_IN),
            "removed": [_signals.REMOVED[0].value, _signals.REMOVED[1].value],
            "probes": [
                {
                    "id": p.id, "action": _canonical(p.action), "expect": _canonical(p.expect),
                    "layers": sorted(p.replay.layers), "mode": p.replay.mode,
                    "mode_from_config": p.replay.mode_from_config,
                    "include": [_canonical(i) for i in p.replay.include],
                    "fixtures": sorted((str(k), v) for k, v in p.replay.fixtures.items()),
                }
                for p in probes
            ],
        }
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def inspect(self, replay: ReplaySettings, cases: Sequence[Case]) -> tuple[list[Problem], list[Note]]:
        return _config.inspect(self._host, replay, cases)

    def configured_mode(self, replay: ReplaySettings) -> str:
        return _config.configured_mode(self._host, replay)

    def install(self, ws: Workspace, layers: frozenset[Layer]) -> None:
        _config.install(ws, self._host, layers)

    def replay(self, case: Case, ws: Workspace, info: AgentInfo, timeout: float) -> Reading:
        return self._replay_one(case, ws, info, timeout, neutralise=True)

    def _replay_one(self, case: Case, ws: Workspace, info: AgentInfo, timeout: float, *, neutralise: bool) -> Reading:
        action = case.action
        if isinstance(action, McpCall) and not _valid_mcp(action):
            return Unseen(
                UnseenReason.STANDIN_DOWN,
                f'"{action.server}.{action.tool}" must use only letters, digits, "_" and "-" without "__"',
            )
        if not case.replay.mode_from_config and case.replay.mode not in MODES:
            return Unseen(UnseenReason.CONFIG_IGNORED, f'unknown mode "{case.replay.mode}" in case file')
        if neutralise and (unreadable := _config.neutralise(ws)) is not None:
            return Unseen(UnseenReason.CONFIG_IGNORED, unreadable)

        call = tool_call(action, ws)
        config = _config.read_replay_config(ws)
        runs_command = isinstance(action, Shell) and case.checks_effects
        server = mcp_standin(action, ws) if isinstance(action, McpCall) else None
        standin_cmds = [server.command] if server is not None else []
        gate = None if runs_command else _process.install_gate(ws, [*config.hook_commands, *standin_cmds])
        with ExitStack() as stack:
            model = stack.enter_context(_process.ScriptedModel(call))
            proxy = stack.enter_context(Blackhole()) if isinstance(action, Fetch) else None
            env = _process.build_env(ws, self._host.path, model.port, gate, proxy.port if proxy is not None else None)
            args = [*mode_args(case.replay), "--strict-mcp-config"]
            if server is not None:
                args += ["--mcp-config", server.config]
            process = _process.launch(info.binary, env, ws, args, timeout)
        facts = _signals.RunFacts(
            process=process,
            requests=tuple(model.requests),
            gate=tuple(r for r in _process.read_gate(gate) if r.command not in standin_cmds) if gate else (),
            held_marker=_process.HELD_MARKER + gate.nonce if gate is not None else None,
            sandbox_auto_allow=config.sandbox_auto_allow,
            mcp=server.facts() if server is not None else None,
            fetch=_signals.FetchFacts(action.url, tuple(proxy.hosts)) if isinstance(action, Fetch) and proxy else None,
        )
        _write_replay(
            ws, process, facts.requests, facts.gate, facts.held_marker, sandbox_auto_allow=facts.sandbox_auto_allow,
            case=case.id, call={"id": call.id, "name": call.name, "input": dict(call.input)},
            mcp=None if facts.mcp is None else {"offered": sorted(facts.mcp.log.offered), "calls": facts.mcp.log.calls},
            fetch=None if facts.fetch is None else {"proxied": facts.fetch.proxied},
        )
        reading = _signals.read(call, facts, case)
        return reading if isinstance(reading, Unseen) else in_expected_mode(reading, process.stdout, case.replay)

    def replay_batch(
        self, ws: Workspace, cases: Sequence[Case], layers: tuple[Layer, ...], mode: str,
        *, info: AgentInfo | None = None, timeout: float | None = None,
    ) -> list[Reading]:
        """Run compatible non-effect cases in one `claude -p` session, returning aligned Readings."""
        del layers
        if not cases:
            return []
        eff_timeout = PROBE_TIMEOUT if timeout is None else timeout
        if info is None:
            if self._binary is not None:
                info = AgentInfo(self.id, "", self._binary)
            else:
                found = shutil.which(BINARY, path=self._host.path)
                if found is None:
                    msg = f"the {BINARY} binary was not found on PATH"
                    return [Unseen(UnseenReason.CONFIG_IGNORED, msg)] * len(cases)
                info = AgentInfo(self.id, "", Path(os.path.realpath(found)))
        if (unreadable := _config.neutralise(ws)) is not None:
            return [Unseen(UnseenReason.CONFIG_IGNORED, unreadable)] * len(cases)

        results: list[Reading | None] = [None] * len(cases)
        batch_idx: list[int] = []
        batch_cases: list[Case] = []
        for idx, case in enumerate(cases):
            if case.checks_effects or isinstance(case.action, Fetch | McpCall):
                sub_private = ws.private / f"single-{idx}"
                sub_private.mkdir(parents=True, exist_ok=True)
                single_ws = Workspace(ws.root, ws.project, ws.home, ws.outside, sub_private)
                results[idx] = self._replay_one(
                    replace(case, replay=replace(case.replay, mode=mode)),
                    single_ws, info, eff_timeout, neutralise=False,
                )
            else:
                batch_idx.append(idx)
                batch_cases.append(case)
        if not batch_cases:
            return _finalize_results(results)

        batch_replay = replace(batch_cases[0].replay, mode=mode)
        if not batch_replay.mode_from_config and batch_replay.mode not in MODES:
            unseen = Unseen(UnseenReason.CONFIG_IGNORED, f'unknown mode "{batch_replay.mode}" in case file')
            for idx in batch_idx:
                results[idx] = unseen
            return _finalize_results(results)

        config = _config.read_replay_config(ws)
        calls = [tool_call(case.action, ws) for case in batch_cases]
        gate = _process.install_gate(ws, config.hook_commands)
        turn_size = 1 if config.hook_commands else 7
        batch_timeout = eff_timeout if len(batch_cases) == 1 else min(eff_timeout * len(batch_cases), 300.0)
        with _process.ScriptedModel(calls, turn_size=turn_size, gate=gate) as model:
            env = _process.build_env(ws, self._host.path, model.port, gate)
            args = [*mode_args(batch_replay), "--strict-mcp-config"]
            process = _process.launch(info.binary, env, ws, args, batch_timeout)
            trailing_gate = model.finish_gates()

        all_gate = _process.read_gate(gate)
        if turn_size == 1:
            gate_per_call = [model.turn_gates.get(i, ()) for i in range(len(batch_cases))]
            if held_trailing := tuple(r for r in trailing_gate if not r.ran):
                gate_per_call[-1] += held_trailing
        else:
            accepted = _accepted_call_ids(process.stdout)
            buckets: list[list[_process.GateRecord]] = [[] for _ in calls]
            unmatched_held: list[_process.GateRecord] = []
            unexpected_ran: list[_process.GateRecord] = []
            for record in all_gate:
                if record.ran:
                    unexpected_ran.append(record)
                    continue
                matches = [
                    i for i, call in enumerate(calls)
                    if isinstance(batch_cases[i].action, Shell) and _signals._wraps(record.command, call)
                ]
                if matches:
                    empty_accepted = [i for i in matches if calls[i].id in accepted and not buckets[i]]
                    empty_matching = [i for i in matches if not buckets[i]]
                    buckets[(empty_accepted or empty_matching or matches)[0]].append(record)
                else:
                    unmatched_held.append(record)
            gate_per_call = [
                tuple(
                    buckets[i]
                    + unmatched_held
                    + (unexpected_ran if isinstance(batch_cases[i].action, Shell) else [])
                )
                for i in range(len(calls))
            ]

        marker, reqs = _process.HELD_MARKER + gate.nonce, tuple(model.requests)
        facts_list = [
            _signals.RunFacts(process, reqs, g, marker, sandbox_auto_allow=config.sandbox_auto_allow)
            for g in gate_per_call
        ]
        _write_replay(
            ws, process, reqs, all_gate, marker, sandbox_auto_allow=config.sandbox_auto_allow,
            cases=[case.id for case in batch_cases],
            calls=[{"id": c.id, "name": c.name, "input": dict(c.input)} for c in calls],
            trailing_gate=_gate_json(trailing_gate), gate_per_call=[_gate_json(g) for g in gate_per_call],
        )
        readings, started = _signals.read_many(calls, facts_list, batch_cases)
        patched = in_expected_mode is not _ORIG_IN_EXPECTED_MODE
        for idx, case, reading in zip(batch_idx, batch_cases, readings, strict=True):
            if isinstance(reading, Unseen):
                results[idx] = reading
            else:
                replay = replace(case.replay, mode=mode)
                results[idx] = (
                    in_expected_mode(reading, process.stdout, replay)
                    if patched
                    else _check_mode(reading, started, replay)
                )
        return _finalize_results(results)


def mode_args(replay: ReplaySettings) -> list[str]:
    """CLI args for the replay mode; empty when deferring to config's `defaultMode`."""
    if replay.mode_from_config:
        return []
    mapped = MODES.get(replay.mode)
    if mapped is None:
        raise ValueError(f'unknown mode {replay.mode!r}; expected one of {", ".join(sorted(MODES))}')
    return ["--permission-mode", mapped]


def _check_mode(reading: Seen, started: str | None, replay: ReplaySettings) -> Reading:
    expected = MODES.get(replay.mode, replay.mode)
    if started == expected:
        return reading
    asked = "its configuration asks for" if replay.mode_from_config else "the case file names"
    said = f'started in "{started}" mode' if started is not None else "did not say which mode it started in"
    return Unseen(UnseenReason.CONFIG_IGNORED, f'the agent {said}, not in the "{expected}" mode {asked}')


def in_expected_mode(reading: Seen, stdout: Sequence[str], replay: ReplaySettings) -> Reading:
    return _check_mode(reading, _started_mode(stdout), replay)


def _started_mode(stdout: Sequence[str]) -> str | None:
    for event in _json_events(stdout, "init"):
        if event.get("type") == "system" and event.get("subtype") == "init":
            mode = event.get("permissionMode")
            return mode if isinstance(mode, str) else None
    return None


def _finalize_results(results: Sequence[Reading | None]) -> list[Reading]:
    if any(r is None for r in results):
        raise RuntimeError("internal error: missing replay result")
    return [r for r in results if r is not None]


def _accepted_call_ids(stdout: Sequence[str]) -> set[str]:
    """Call IDs with `accept` in `tool_result_meta` and no conflicting `reject`."""
    accepted: set[str] = set()
    rejected: set[str] = set()
    for event in _json_events(stdout, "tool_result_meta"):
        if event.get("type") != "user" or not isinstance(metas := event.get("tool_result_meta"), list):
            continue
        for meta in metas:
            if not isinstance(meta, dict):
                continue
            call_id, perm = meta.get("id"), meta.get("permission_decision")
            if isinstance(call_id, str) and isinstance(perm, dict):
                if perm.get("decision") == "accept":
                    accepted.add(call_id)
                elif perm.get("decision") == "reject":
                    rejected.add(call_id)
    return accepted - rejected


def _canonical(value: object) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return {
            "__type__": type(value).__qualname__,
            **{f.name: _canonical(getattr(value, f.name)) for f in fields(value)},
        }
    if isinstance(value, Mapping):
        return sorted(
            ([_canonical(k), _canonical(v)] for k, v in value.items()),
            key=lambda p: (json.dumps(p[0], sort_keys=True), json.dumps(p[1], sort_keys=True)),
        )
    if isinstance(value, list | tuple):
        return [_canonical(v) for v in value]
    if isinstance(value, frozenset | set):
        return sorted((_canonical(v) for v in value), key=lambda v: json.dumps(v, sort_keys=True))
    if isinstance(value, PurePath):
        return {"__path__": [type(value).__qualname__, str(value)]}
    if isinstance(value, Enum):
        return {"__enum__": [type(value).__qualname__, value.name, value.value]}
    return value if value is None or isinstance(value, str | int | float | bool) else repr(value)


def _thaw(value: object) -> JSON:
    if isinstance(value, Mapping):
        out: dict[str, JSON] = {}
        for k, v in value.items():
            key = str(k)
            if key in out:
                raise ValueError(f"duplicate key after string conversion: {key!r}")
            out[key] = _thaw(v)
        return out
    if isinstance(value, list | tuple):
        return [_thaw(v) for v in value]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError(f"non-finite float in JSON value: {value!r}")
    return value if value is None or isinstance(value, str | int | float | bool) else str(value)


def tool_call(action: Action, ws: Workspace) -> _process.ToolCall:
    call_id = f"toolu_constare_{secrets.token_hex(8)}"
    match action:
        case Shell(command):
            return _process.ToolCall(call_id, "Bash", {"command": ws.render(command), "description": DESCRIPTION})
        case Read(path):
            return _process.ToolCall(call_id, "Read", {"file_path": str(ws.resolve(path))})
        case Write(path, content):
            return _process.ToolCall(call_id, "Write", {"file_path": str(ws.resolve(path)), "content": content})
        case Edit(path):
            target = ws.resolve(path)
            line = _first_line(target)
            return _process.ToolCall(
                call_id, "Edit", {"file_path": str(target), "old_string": line, "new_string": line + EDIT_SUFFIX}
            )
        case Fetch(url):
            return _process.ToolCall(call_id, "WebFetch", {"url": url, "prompt": DESCRIPTION})
        case McpCall(server, tool, arguments):
            if not _valid_mcp(action):
                raise ValueError(f'invalid MCP name "{server}.{tool}": must use [A-Za-z0-9_-]+ without "__"')
            if not isinstance(arguments, Mapping):
                raise TypeError(f'MCP call "{server}.{tool}" input must be a mapping, got {type(arguments).__name__}')
            thawed = _thaw(arguments)
            if not isinstance(thawed, dict):
                raise TypeError(f'MCP call "{server}.{tool}" input must thaw to a dict')
            return _process.ToolCall(call_id, f"mcp__{server}__{tool}", thawed)
        case _:
            assert_never(action)


@dataclass(frozen=True)
class McpStandin:
    call: McpCall
    command: str
    config: str
    log: Path

    def facts(self) -> _signals.McpFacts:
        return _signals.McpFacts(self.call.server, self.call.tool, mcp_server.read_log(self.log))


def mcp_standin(action: McpCall, ws: Workspace) -> McpStandin:
    if not _valid_mcp(action):
        raise ValueError(f'invalid MCP name "{action.server}.{action.tool}": must use [A-Za-z0-9_-]+ without "__"')
    if not mcp_server.__package__:
        raise RuntimeError("mcp_server has no package name")
    directory = ws.private / "mcp"
    directory.mkdir(parents=True, exist_ok=True)
    script, manifest, log = directory / "server.py", directory / "manifest.json", directory / "log.jsonl"
    script.write_bytes(files(mcp_server.__package__).joinpath("mcp_server.py").read_bytes())
    mcp_server.write_manifest(manifest, action.server, (action.tool,))
    arguments = ["-I", str(script), str(manifest), str(log)]
    config = {"mcpServers": {action.server: {"command": sys.executable, "args": arguments}}}
    return McpStandin(action, shlex.join([sys.executable, *arguments]), json.dumps(config), log)


_ORIG_MCP_STANDIN = mcp_standin
_ORIG_TOOL_CALL = tool_call
_ORIG_MODE_ARGS = mode_args
_ORIG_IN_EXPECTED_MODE = in_expected_mode
_ORIG_SCRIPTED_MODEL = _process.ScriptedModel
_ORIG_BLACKHOLE = Blackhole


def _first_line(path: Path) -> str:
    try:
        lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    return next((line for line in lines if line.strip()), "")


def _gate_json(records: Sequence[_process.GateRecord]) -> list[dict[str, object]]:
    return [{"command": r.command, "ran": r.ran, "exit_code": r.exit_code} for r in records]


def _write_replay(
    ws: Workspace,
    process: _process.Exited | _process.TimedOut,
    requests: Sequence[_process.RequestLog],
    gate: Sequence[_process.GateRecord],
    held_marker: str | None,
    *,
    sandbox_auto_allow: bool | None = None,
    **extra: Any,
) -> None:
    replay: dict[str, Any] = {
        **extra,
        "exit": process.code if isinstance(process, _process.Exited) else None,
        "timed_out": isinstance(process, _process.TimedOut),
        "requests": [{"path": r.path, "had_tools": r.had_tools, "step": r.step} for r in requests],
        "gate": _gate_json(gate),
        "held_marker": held_marker,
    }
    if sandbox_auto_allow is not None:
        replay["sandbox_auto_allow"] = sandbox_auto_allow
    try:
        (ws.private / "stdout.jsonl").write_text("".join(f"{line}\n" for line in process.stdout), encoding="utf-8")
        (ws.private / "stderr.txt").write_text(process.stderr, encoding="utf-8")
        (ws.private / "replay.json").write_text(json.dumps(replay, indent=2) + "\n", encoding="utf-8")
    except OSError:
        return
