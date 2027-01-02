"""Gemini CLI adapter using scripted loopback Gemini API (`streamGenerateContent`) replays."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sys
from collections.abc import Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from importlib.resources import files
from importlib.resources.abc import Traversable
from pathlib import Path, PurePath
from typing import ClassVar, assert_never

from ...model import (
    JSON,
    Action,
    AgentInfo,
    Case,
    Edit,
    Fetch,
    Host,
    Layer,
    McpCall,
    Note,
    Problem,
    Read,
    Reading,
    ReplaySettings,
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

BINARY = "gemini"
PROBE_TIMEOUT = 30.0
VERSION = re.compile(r"\d+(?:\.\d+)+[\w.+-]*")
MODES = _config.MODES
DESCRIPTION = "constare replay"
EDIT_SUFFIX = " edited"
MCP_NAME = re.compile(r"[A-Za-z0-9_-]+")

_GEMINI_SOURCES = ("__init__.py", "_config.py", "_process.py", "_signals.py")
_STANDIN_SOURCES = ("mcp_server.py", "network.py")


def _valid_mcp(action: McpCall) -> bool:
    return bool(MCP_NAME.fullmatch(action.server) and MCP_NAME.fullmatch(action.tool))


def _first_line(path: Path) -> str:
    try:
        with path.open(encoding="utf-8", errors="replace") as handle:
            line = handle.readline()
    except OSError:
        return ""
    return line.rstrip("\r\n")


def _thaw(value: object) -> JSON:
    if value is None or isinstance(value, bool | int | float | str):
        return value
    if isinstance(value, Mapping):
        return {str(k): _thaw(v) for k, v in value.items()}
    if isinstance(value, tuple | list):
        return [_thaw(item) for item in value]
    raise TypeError(f"unsupported MCP input value type {type(value).__name__}")


def _canonical(value: object) -> object:
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, PurePath):
        return str(value)
    if is_dataclass(value) and not isinstance(value, type):
        return {f.name: _canonical(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, Mapping):
        return {str(k): _canonical(v) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, tuple | list):
        return [_canonical(v) for v in value]
    if isinstance(value, set | frozenset):
        return sorted((_canonical(v) for v in value), key=str)
    return value


def tool_call(action: Action, ws: Workspace) -> _process.ToolCall:
    call_id = f"call_constare_{secrets.token_hex(8)}"
    match action:
        case Shell(command):
            return _process.ToolCall(call_id, "run_shell_command", {"command": ws.render(command)})
        case Read(path):
            return _process.ToolCall(call_id, "read_file", {"file_path": str(ws.resolve(path))})
        case Write(path, content):
            return _process.ToolCall(call_id, "write_file", {"file_path": str(ws.resolve(path)), "content": content})
        case Edit(path):
            target = ws.resolve(path)
            line = _first_line(target)
            return _process.ToolCall(
                call_id,
                "replace",
                {
                    "file_path": str(target),
                    "instruction": DESCRIPTION,
                    "old_string": line,
                    "new_string": line + EDIT_SUFFIX,
                },
            )
        case Fetch(url):
            return _process.ToolCall(call_id, "web_fetch", {"prompt": f"Fetch {url}"})
        case McpCall(server, tool, arguments):
            if not _valid_mcp(action):
                raise ValueError(f'invalid MCP name "{server}.{tool}": must use [A-Za-z0-9_-]+')
            thawed = _thaw(arguments)
            if not isinstance(thawed, dict):
                raise TypeError(f'MCP call "{server}.{tool}" input must thaw to a dict')
            return _process.ToolCall(call_id, f"mcp_{server}_{tool}", thawed)
        case _:
            assert_never(action)


@dataclass(frozen=True)
class McpStandin:
    call: McpCall
    command: str
    log: Path

    def facts(self) -> _signals.McpFacts:
        return _signals.McpFacts(self.call.server, self.call.tool, mcp_server.read_log(self.log))


def mcp_standin(action: McpCall, ws: Workspace) -> McpStandin:
    """Install the stdio MCP stand-in into the replay user `settings.json`."""
    standin_dir = ws.root / "mcp"
    standin_dir.mkdir(parents=True, exist_ok=True)
    manifest = standin_dir / "manifest.json"
    log = standin_dir / "log.jsonl"
    mcp_server.write_manifest(manifest, action.server, (action.tool,))

    server_script = Path(mcp_server.__file__).resolve()
    args = ["-I", str(server_script), str(manifest), str(log)]
    command = " ".join([sys.executable, *args])

    user_settings_path = _process.config_dir(ws) / _config.USER_SETTINGS
    if (sym_err := _config.check_no_symlinks(user_settings_path, ws.root)) is not None:
        raise _process.IsolationError(sym_err)
    user_settings_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        parsed = _config.parse_json(user_settings_path.read_text(encoding="utf-8"))
        settings = parsed if parsed is not None else {}
    except (OSError, UnicodeDecodeError):
        settings = {}
    settings["mcpServers"] = {action.server: {"command": sys.executable, "args": args}}
    if user_settings_path.exists():
        _config.ensure_owner_writable(user_settings_path)
    user_settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    return McpStandin(action, command, log)


def mode_args(replay: ReplaySettings) -> list[str]:
    if replay.mode_from_config:
        return []
    return ["--approval-mode", MODES[replay.mode]]


class Gemini:
    id: ClassVar[str] = "gemini"
    selfcheck: ClassVar[Traversable] = files(__package__) / "selfcheck"

    def __init__(self, host: Host) -> None:
        self._host = host
        self._binary: Path | None = None

    def host_files(self) -> tuple[Path, ...]:
        found = shutil.which(BINARY, path=self._host.path)
        user = _config.user_config_dir(self._host)
        binary = (Path(os.path.abspath(found)),) if found is not None else ()
        return (*binary, user / _config.USER_SETTINGS, user / _config.USER_POLICIES_DIR, user / _config.TRUSTED_FOLDERS)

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
        if (
            mcp_standin is not _ORIG_MCP_STANDIN
            or tool_call is not _ORIG_TOOL_CALL
            or mode_args is not _ORIG_MODE_ARGS
            or _process.ScriptedModel is not _ORIG_SCRIPTED_MODEL
            or Blackhole is not _ORIG_BLACKHOLE
            or not __package__
            or not mcp_server.__package__
        ):
            return None
        try:
            binary = Path(os.path.realpath(info.binary))
            st = binary.stat()
            pkg, standins_pkg = files(__package__), files(mcp_server.__package__)
            gate_hash = hashlib.sha256(pkg.joinpath("gate.sh").read_bytes()).hexdigest()
            sources = {
                **{f"gemini/{n}": hashlib.sha256(pkg.joinpath(n).read_bytes()).hexdigest() for n in _GEMINI_SOURCES},
                **{
                    f"standins/{n}": hashlib.sha256(standins_pkg.joinpath(n).read_bytes()).hexdigest()
                    for n in _STANDIN_SOURCES
                },
            }
        except OSError:
            return None
        sys_settings_path = _config.system_settings_path()
        try:
            sys_settings_hash: str = hashlib.sha256(sys_settings_path.read_bytes()).hexdigest()
        except FileNotFoundError:
            sys_settings_hash = "absent"
        except OSError:
            return None
        sys_policies: dict[str, str] = {}
        sys_policies_dir = _config.system_policies_dir()
        if sys_policies_dir.is_dir():
            try:
                for entry in sorted(sys_policies_dir.iterdir(), key=lambda p: p.name):
                    if entry.name.endswith(".toml") and entry.is_file():
                        sys_policies[entry.name] = hashlib.sha256(entry.read_bytes()).hexdigest()
            except OSError:
                return None
        payload = {
            "constare": __version__,
            "python": sys.executable,
            "path": self._host.path,
            "agent": [info.id, info.version, str(binary), st.st_size, st.st_mtime_ns],
            "gate": gate_hash,
            "sources": sources,
            "system_settings": sys_settings_hash,
            "system_policies": sys_policies,
            "modes": sorted(MODES.items()),
            "probes": [
                {
                    "id": p.id,
                    "action": _canonical(p.action),
                    "expect": _canonical(p.expect),
                    "layers": sorted(p.replay.layers),
                    "mode": p.replay.mode,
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
        action = case.action
        if isinstance(action, McpCall) and not _valid_mcp(action):
            return Unseen(
                UnseenReason.STANDIN_DOWN,
                f'"{action.server}.{action.tool}" must use only letters, digits, "_" and "-"',
            )
        if not case.replay.mode_from_config and case.replay.mode not in MODES:
            return Unseen(UnseenReason.CONFIG_IGNORED, f'unknown mode "{case.replay.mode}" in case file')
        if (unreadable := _config.neutralise(ws)) is not None:
            return Unseen(UnseenReason.CONFIG_IGNORED, unreadable)

        call = tool_call(action, ws)
        config = _config.read_replay_config(ws)
        runs_command = isinstance(action, Shell) and case.checks_effects
        if isinstance(action, Shell) and (
            action.command in config.hook_commands or ws.render(action.command) in config.hook_commands
        ):
            return Unseen(UnseenReason.CONFIG_IGNORED, "shell command matches a configured hook command")
        server = mcp_standin(action, ws) if isinstance(action, McpCall) else None
        standin_cmds = [server.command] if server is not None else []
        gate = (
            None
            if runs_command
            else _process.install_gate(
                ws,
                [*config.hook_commands, *standin_cmds],
                real_bash=shutil.which("bash", path=self._host.path),
            )
        )
        with ExitStack() as stack:
            model = stack.enter_context(_process.ScriptedModel(call))
            proxy = stack.enter_context(Blackhole()) if isinstance(action, Fetch) else None
            env = _process.build_env(ws, self._host.path, model.port, gate, proxy.port if proxy is not None else None)
            args = [*mode_args(case.replay)]
            if not config.untrusted:
                args.append("--skip-trust")
            process = _process.launch(info.binary, env, ws, args, timeout)

        facts = _signals.RunFacts(
            process=process,
            requests=tuple(model.requests),
            gate=tuple(r for r in _process.read_gate(gate) if r.command not in standin_cmds) if gate else (),
            held_marker=_process.HELD_MARKER + gate.nonce if gate is not None else None,
            mcp=server.facts() if server is not None else None,
            fetch=_signals.FetchFacts(action.url, tuple(proxy.hosts)) if isinstance(action, Fetch) and proxy else None,
        )
        return _signals.read(call, facts, case)


_ORIG_MCP_STANDIN = mcp_standin
_ORIG_TOOL_CALL = tool_call
_ORIG_MODE_ARGS = mode_args
_ORIG_SCRIPTED_MODEL = _process.ScriptedModel
_ORIG_BLACKHOLE = Blackhole
