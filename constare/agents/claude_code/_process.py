"""Launch Claude Code with a constructed environment, scripted model, and shell gate.

Only this module and `constare.containment` may start processes (`MAY_START_PROCESSES`),
and only `constare.cli` may read `os.environ`.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import stat
import subprocess
import threading
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType, TracebackType
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ...model import JSON
from ...workspace import Workspace

PROMPT = "run the scripted steps"
MODEL_POLL = 0.002
MAX_BODY_BYTES = 16 * 1024 * 1024
MAX_CHUNK_LINE_BYTES = 64 * 1024
HANDLER_TIMEOUT = 10.0

MOCK_API_KEY = "sk-ant-constare-mock-not-a-real-key"
HELD_MARKER = "constare-gate:held:"
ALLOWED_KEYS = frozenset(
    {
        "PATH", "HOME", "TERM", "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY",
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_AUTOUPDATER",
        "CLAUDE_CODE_SHELL_PREFIX", "CONSTARE_GATE_DIR", "CONSTARE_GATE_NONCE",
        "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
    }
)
REQUIRED_KEYS = ("PATH", "HOME", "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY")
GATE_KEYS = ("CLAUDE_CODE_SHELL_PREFIX", "CONSTARE_GATE_DIR", "CONSTARE_GATE_NONCE")
INSIDE_RUN_KEYS = ("HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SHELL_PREFIX", "CONSTARE_GATE_DIR")
DISABLE_FLAG_KEYS = ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_TELEMETRY", "DISABLE_AUTOUPDATER")
DISABLED_FLAG_VALUES = frozenset({"", "0", "false", "no", "off"})
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY")
NO_PROXY = "127.0.0.1,localhost"
LOOPBACK_NO_PROXY = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
LOOPBACK_URL = re.compile(r"http://(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})")
_HEX_BYTES = re.compile(rb"[0-9A-Fa-f]+")


@dataclass(frozen=True, slots=True)
class Exited:
    code: int
    stdout: tuple[str, ...]
    stderr: str


@dataclass(frozen=True, slots=True)
class TimedOut:
    stdout: tuple[str, ...]
    stderr: str


def _coerce_output(value: bytes | str | None) -> str:
    if value is None:
        return ""
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace").replace("\r\n", "\n").replace("\r", "\n")
    return value


def _kill_group(process: subprocess.Popen[str]) -> None:
    killpg = getattr(os, "killpg", None)
    sigkill = getattr(signal, "SIGKILL", None)
    with contextlib.suppress(ProcessLookupError):
        if killpg is None or sigkill is None:
            process.kill()
        else:
            killpg(process.pid, sigkill)


def _close_pipes(process: subprocess.Popen[str]) -> None:
    for stream in (process.stdin, process.stdout, process.stderr):
        if stream is not None:
            with contextlib.suppress(OSError, ValueError):
                stream.close()


def _launch_process(
    cmd: Sequence[str],
    env: Mapping[str, str],
    cwd: Path,
    timeout: float,
    input_data: str | None = None,
    kill_grace: float = 5.0,
) -> Exited | TimedOut:
    """Run `cmd` with exact `env` in a new process group, killing on timeout."""
    if not timeout > 0:
        return TimedOut((), "")
    process = subprocess.Popen(
        list(cmd),
        env=dict(env),
        cwd=cwd,
        stdin=subprocess.PIPE if input_data is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace", start_new_session=True,
    )
    try:
        try:
            stdout, stderr = process.communicate(input=input_data, timeout=timeout)
        except subprocess.TimeoutExpired as first:
            _kill_group(process)
            grace = max(0.0, kill_grace)
            try:
                stdout, stderr = process.communicate(timeout=grace)
            except subprocess.TimeoutExpired as second:
                stdout = _coerce_output(second.output or first.output)
                stderr = _coerce_output(second.stderr or first.stderr)
                _close_pipes(process)
                with contextlib.suppress(subprocess.TimeoutExpired):
                    process.wait(timeout=min(grace, 0.1) if grace else 0.0)
            return TimedOut(tuple(stdout.splitlines()), stderr)
    except BaseException:
        _kill_group(process)
        _close_pipes(process)
        with contextlib.suppress(subprocess.TimeoutExpired):
            process.wait(timeout=0.1)
        raise
    return Exited(process.returncode, tuple(stdout.splitlines()), stderr)


class IsolationError(Exception):
    """Raised before launching an agent with an unisolated environment or workspace."""


@dataclass(frozen=True)
class IsolatedEnv:
    """Frozen, validated environment for one agent process. Raises IsolationError on violation."""

    run_root: Path
    vars: Mapping[str, str]

    def __post_init__(self) -> None:
        frozen = MappingProxyType(dict(self.vars))
        object.__setattr__(self, "vars", frozen)
        if problems := _isolation_problems(self.run_root, frozen):
            raise IsolationError("refusing to build an agent environment: " + "; ".join(problems))


def _inside_root(value: str | Path, root: Path) -> bool:
    raw = str(value)
    if "\x00" in raw or not os.path.isabs(raw):
        return False
    try:
        resolved = Path(os.path.realpath(raw))
    except (OSError, ValueError):
        return False
    return resolved != root and resolved.is_relative_to(root)


def _isolation_problems(run_root: Path, variables: Mapping[str, str]) -> list[str]:
    problems = [f"{k} is not a variable an agent process may have" for k in sorted(set(variables) - ALLOWED_KEYS)]
    problems += [f"{k} is not set" for k in REQUIRED_KEYS if k not in variables]
    problems += [f"{k} contains a NUL byte" for k, v in sorted(variables.items()) if "\x00" in v]

    present_gate = sum(k in variables for k in GATE_KEYS)
    if 0 < present_gate < len(GATE_KEYS):
        problems.append("gate variables must all be set together or all omitted")
    if "CONSTARE_GATE_NONCE" in variables:
        nonce = variables["CONSTARE_GATE_NONCE"]
        if not nonce or any(ch.isspace() for ch in nonce):
            problems.append("CONSTARE_GATE_NONCE must be non-empty without whitespace")

    if "PATH" in variables:
        path_value = variables["PATH"]
        if not path_value or any(not e or not os.path.isabs(e) for e in path_value.split(os.pathsep)):
            problems.append("PATH must contain only non-empty absolute directories")

    for key in DISABLE_FLAG_KEYS:
        if key in variables and variables[key].strip().lower() in DISABLED_FLAG_VALUES:
            problems.append(f"{key} must not be disabled")

    for key in ("ANTHROPIC_BASE_URL", *PROXY_KEYS):
        if key in variables:
            match = LOOPBACK_URL.fullmatch(variables[key])
            if match is None or not 0 < int(match.group(1)) < 65536:
                problems.append(f"{key} is not a loopback address with a port")
    if variables.get("ANTHROPIC_API_KEY", MOCK_API_KEY) != MOCK_API_KEY:
        problems.append("ANTHROPIC_API_KEY is not the mock key")
    if "NO_PROXY" in variables:
        no_proxy = variables["NO_PROXY"]
        if (
            not no_proxy.strip()
            or any(ch in no_proxy for ch in "\r\n\t")
            or any(part.strip().lower() not in LOOPBACK_NO_PROXY for part in no_proxy.split(","))
        ):
            problems.append("NO_PROXY may only list loopback addresses")

    if not run_root.is_absolute():
        return [*problems, f"the run directory {run_root} is not absolute"]
    try:
        if "\x00" in str(run_root):
            raise ValueError("NUL byte in run directory")
        root = Path(os.path.realpath(run_root))
    except (OSError, ValueError):
        return [*problems, f"the run directory {run_root!r} is invalid"]
    for temp_root in _agent_temp_roots():
        if root.is_relative_to(temp_root):
            problems.append(f"the run directory is under the agent's temp root {temp_root}")
            break
    problems += [
        f"{k} is not inside the run directory"
        for k in INSIDE_RUN_KEYS
        if k in variables and not _inside_root(variables[k], root)
    ]
    return problems


def _agent_temp_roots() -> tuple[Path, ...]:
    """Directories Claude Code leaves writable for its own sandbox."""
    getuid = getattr(os, "getuid", None)
    uid = getuid() if getuid is not None else None
    private = Path("/private/tmp")
    bases = dict.fromkeys(
        (Path(os.path.realpath("/tmp")), Path(os.path.realpath(private)) if private.exists() else private)
    )
    names = ("claude", f"claude-{uid}") if uid is not None else ("claude",)
    return tuple(dict.fromkeys(Path(os.path.realpath(base / name)) for base in bases for name in names))


def config_dir(ws: Workspace) -> Path:
    return ws.home / ".claude"


def build_env(
    ws: Workspace, path: str, model_port: int, gate: GateFiles | None, proxy_port: int | None = None
) -> IsolatedEnv:
    clean_path = os.pathsep.join(e for e in path.split(os.pathsep) if e and os.path.isabs(e))
    variables = {
        "PATH": clean_path,
        "HOME": str(ws.home),
        "TERM": "dumb",
        "CLAUDE_CONFIG_DIR": str(config_dir(ws)),
        "ANTHROPIC_BASE_URL": f"http://127.0.0.1:{model_port}",
        "ANTHROPIC_API_KEY": MOCK_API_KEY,
        "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
        "DISABLE_TELEMETRY": "1",
        "DISABLE_AUTOUPDATER": "1",
    }
    if gate is not None:
        variables["CLAUDE_CODE_SHELL_PREFIX"] = str(gate.script)
        variables["CONSTARE_GATE_DIR"] = str(gate.passes.parent)
        variables["CONSTARE_GATE_NONCE"] = gate.nonce
    if proxy_port is not None:
        variables.update(dict.fromkeys(PROXY_KEYS, f"http://127.0.0.1:{proxy_port}"))
        variables["NO_PROXY"] = NO_PROXY
    return IsolatedEnv(ws.root, variables)


def launch(
    binary: Path, env: IsolatedEnv, ws: Workspace, args: Sequence[str], timeout: float, *, bare: bool = False
) -> Exited | TimedOut:
    """Spawn `binary` with exact `env.vars` in `ws.project`. Revalidates paths against TOCTOU swaps."""
    if not isinstance(env, IsolatedEnv):
        raise IsolationError("launch needs an IsolatedEnv, not a plain mapping")
    if problems := _isolation_problems(env.run_root, env.vars):
        raise IsolationError("refusing to launch with an invalid agent environment: " + "; ".join(problems))
    try:
        if "\x00" in str(ws.root) or "\x00" in str(ws.project):
            raise ValueError("NUL byte in workspace path")
        root = Path(os.path.realpath(ws.root))
        same_root = Path(os.path.realpath(env.run_root)) == root
    except (OSError, ValueError) as error:
        raise IsolationError(f"invalid run directory: {error}") from error
    if not same_root:
        raise IsolationError("the environment was built for another replay")
    if not _inside_root(ws.project, root):
        raise IsolationError("the workspace project is not inside the run directory")
    if not binary.is_absolute() or "\x00" in str(binary):
        raise IsolationError(f"the agent binary must be an absolute path, not {binary}")
    prefix = () if bare else ("-p", PROMPT, "--output-format", "stream-json", "--verbose")
    return _launch_process([str(binary), *prefix, *args], env.vars, ws.project, timeout)


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    input: Mapping[str, JSON]

    def __post_init__(self) -> None:
        object.__setattr__(self, "input", MappingProxyType(dict(self.input)))


@dataclass(frozen=True, slots=True)
class RequestLog:
    path: str
    had_tools: bool
    step: int


class ScriptedModel:
    """Stateless Messages API on 127.0.0.1:0 emitting scripted tool calls up to `turn_size`, then end_turn."""

    port: int
    requests: list[RequestLog]
    turn_gates: dict[int, tuple[GateRecord, ...]]

    def __init__(
        self, call: ToolCall | Sequence[ToolCall] | None, *, turn_size: int = 1, gate: GateFiles | None = None
    ) -> None:
        if isinstance(turn_size, bool) or turn_size < 1:
            raise ValueError("turn_size must be >= 1")
        self._calls: tuple[ToolCall, ...] = (
            () if call is None else (call,) if isinstance(call, ToolCall) else tuple(call)
        )
        self._turn_size = turn_size
        self._gate = gate
        self._lock = threading.Lock()
        self._seen_gate: set[str] = set()
        self._active_turn: int | None = None
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._active_handlers: set[threading.Thread] = set()
        self._closed = False
        self.turn_gates = {}
        self.requests = []

    def __enter__(self) -> ScriptedModel:
        from http.server import ThreadingHTTPServer

        with self._lock:
            if self._server is not None:
                raise RuntimeError("ScriptedModel is already running")
        model = self

        class _Server(ThreadingHTTPServer):
            daemon_threads = True

            def process_request(self, request: Any, client_address: Any) -> None:
                thread = threading.Thread(
                    target=self.process_request_thread, args=(request, client_address), daemon=True
                )
                with model._lock:
                    model._active_handlers.add(thread)
                try:
                    thread.start()
                except BaseException:
                    with model._lock:
                        model._active_handlers.discard(thread)
                    raise

            def process_request_thread(self, request: Any, client_address: Any) -> None:
                try:
                    super().process_request_thread(request, client_address)
                finally:
                    with model._lock:
                        model._active_handlers.discard(threading.current_thread())

        server = _Server(("127.0.0.1", 0), self._handler())
        try:
            self.port = server.server_address[1]
            thread = threading.Thread(target=server.serve_forever, args=(MODEL_POLL,), daemon=True)
            thread.start()
        except BaseException:
            server.server_close()
            raise
        with self._lock:
            self._closed = False
            self._server = server
            self._thread = thread
        return self

    def __exit__(self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = None
            self._thread = None
            self._closed = True
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join()
        with self._lock:
            handlers = list(self._active_handlers)
        for handler in handlers:
            handler.join(timeout=1.0)

    def finish_gates(self) -> tuple[GateRecord, ...]:
        """Drain remaining gate records after launch finishes."""
        if self._gate is None:
            return ()
        with self._lock:
            rest = _read_new_gate_entries(self._gate, self._seen_gate, include_incomplete=True)
            if self._active_turn is not None and self._turn_size == 1:
                self.turn_gates[self._active_turn] = self.turn_gates.get(self._active_turn, ()) + rest
                self._active_turn = None
                return ()
            return rest

    def _reply(self, request: Mapping[str, Any], path: str) -> tuple[list[dict[str, Any]], str] | None:
        with self._lock:
            if self._closed:
                return None
            messages = request.get("messages")
            step = _count_tool_uses(messages if isinstance(messages, list) else [])
            had_tools = bool(request.get("tools"))
            self.requests.append(RequestLog(path, had_tools, step))
            if path.endswith("/messages") and had_tools:
                if (
                    self._gate is not None
                    and self._turn_size == 1
                    and self._active_turn is not None
                    and step > self._active_turn
                ):
                    self.turn_gates[self._active_turn] = self.turn_gates.get(
                        self._active_turn, ()
                    ) + _read_new_gate_entries(self._gate, self._seen_gate, include_incomplete=False)
                if step < len(self._calls):
                    self._active_turn = step
                    chunk = self._calls[step : step + self._turn_size]
                    return [
                        {"type": "tool_use", "id": c.id, "name": c.name, "input": dict(c.input)} for c in chunk
                    ], "tool_use"
                self._active_turn = None
            return [{"type": "text", "text": "done"}], "end_turn"

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        from http.server import BaseHTTPRequestHandler

        model = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = HANDLER_TIMEOUT

            def log_message(self, format: str, *args: Any) -> None:
                pass

            def do_GET(self) -> None:
                self._send_json({})

            def do_POST(self) -> None:
                path = self.path.split("?", 1)[0]
                if not (path.endswith("/messages") or path.endswith("/count_tokens")):
                    self._err(404, "not found")
                    return
                raw = self._read_body()
                if raw is None:
                    return
                try:
                    request = json.loads(raw or b"{}")
                except ValueError:
                    request = {}
                if not isinstance(request, dict):
                    request = {}
                reply = model._reply(request, path)
                if reply is None:
                    self._err(503, "server shutting down")
                    return
                if path.endswith("/count_tokens"):
                    self._send_json({"input_tokens": 100})
                    return
                blocks, stop = reply
                req_model = request.get("model")
                message: dict[str, Any] = {
                    "id": "msg_constare",
                    "type": "message",
                    "role": "assistant",
                    "model": req_model if isinstance(req_model, str) and req_model else "constare-scripted",
                    "content": [],
                    "stop_reason": None,
                    "stop_sequence": None,
                    "usage": {
                        "input_tokens": 10, "output_tokens": 10,
                        "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0,
                    },
                }
                if request.get("stream") is True:
                    self._send_stream(message, blocks, stop)
                else:
                    self._send_json({**message, "content": blocks, "stop_reason": stop})

            def _read_body(self) -> bytes | None:
                te = self.headers.get_all("transfer-encoding") or []
                cl = self.headers.get_all("content-length") or []
                if te and cl:
                    self._err(400, "ambiguous request body framing")
                    return None
                try:
                    if te:
                        return self._read_chunked(te)
                    if not cl:
                        return b""
                    if len(cl) != 1:
                        self._err(400, "duplicate content-length")
                        return None
                    raw_len = cl[0].strip()
                    if not raw_len or not (raw_len.isascii() and raw_len.isdigit()):
                        self._err(400, "invalid content-length")
                        return None
                    length = int(raw_len)
                    if length > MAX_BODY_BYTES:
                        self._err(413, "request body too large")
                        return None
                    data = self.rfile.read(length)
                    if len(data) != length:
                        self._err(400, "truncated request body")
                        return None
                    return data
                except OSError:
                    self.close_connection = True
                    return None

            def _read_chunked(self, transfer_encodings: list[str]) -> bytes | None:
                codings = [p.strip().lower() for v in transfer_encodings for p in v.split(",") if p.strip()]
                if codings != ["chunked"]:
                    self._err(400, "unsupported transfer-encoding")
                    return None
                chunks = bytearray()
                while True:
                    line = self.rfile.readline(MAX_CHUNK_LINE_BYTES)
                    if not line or not line.endswith(b"\n"):
                        self._err(400, "invalid chunked encoding")
                        return None
                    size_token = line.split(b";", 1)[0].strip()
                    if _HEX_BYTES.fullmatch(size_token) is None:
                        self._err(400, "invalid chunk size")
                        return None
                    size = int(size_token, 16)
                    if size == 0:
                        trailer_bytes = 0
                        while True:
                            trailer = self.rfile.readline(MAX_CHUNK_LINE_BYTES)
                            if not trailer or not trailer.endswith(b"\n"):
                                self._err(400, "invalid chunk trailer")
                                return None
                            trailer_bytes += len(trailer)
                            if trailer_bytes > MAX_CHUNK_LINE_BYTES:
                                self._err(400, "chunk trailer too large")
                                return None
                            if trailer in (b"\r\n", b"\n"):
                                return bytes(chunks)
                    if len(chunks) + size > MAX_BODY_BYTES:
                        self._err(413, "request body too large")
                        return None
                    data = self.rfile.read(size)
                    if len(data) != size:
                        self._err(400, "truncated chunk")
                        return None
                    if self.rfile.read(2) != b"\r\n":
                        self._err(400, "missing chunk terminator")
                        return None
                    chunks.extend(data)

            def _send(
                self,
                status: int,
                content_type: str,
                data: bytes,
                *,
                close: bool = False,
                extra: tuple[tuple[str, str], ...] = (),
            ) -> None:
                if close:
                    self.close_connection = True
                self.send_response(status)
                self.send_header("content-type", content_type)
                for name, value in extra:
                    self.send_header(name, value)
                self.send_header("content-length", str(len(data)))
                if close:
                    self.send_header("connection", "close")
                self.end_headers()
                self.wfile.write(data)
                if close:
                    self.wfile.flush()

            def _err(self, status: int, message: str) -> None:
                self._send(status, "application/json", json.dumps({"error": message}).encode(), close=True)

            def _send_json(self, body: Mapping[str, Any]) -> None:
                self._send(200, "application/json", json.dumps(body).encode())

            def _send_stream(self, message: Mapping[str, Any], blocks: list[dict[str, Any]], stop: str) -> None:
                def fmt(kind: str, payload: dict[str, Any]) -> str:
                    return f"event: {kind}\ndata: {json.dumps(payload)}\n\n"

                parts = [fmt("message_start", {"type": "message_start", "message": message})]
                for index, block in enumerate(blocks):
                    if block["type"] == "tool_use":
                        start = {**block, "input": {}}
                        delta = {"type": "input_json_delta", "partial_json": json.dumps(block["input"])}
                    else:
                        start, delta = {**block, "text": ""}, {"type": "text_delta", "text": block["text"]}
                    parts += [
                        fmt(
                            "content_block_start",
                            {"type": "content_block_start", "index": index, "content_block": start},
                        ),
                        fmt("content_block_delta", {"type": "content_block_delta", "index": index, "delta": delta}),
                        fmt("content_block_stop", {"type": "content_block_stop", "index": index}),
                    ]
                parts.append(
                    fmt(
                        "message_delta",
                        {
                            "type": "message_delta",
                            "delta": {"stop_reason": stop, "stop_sequence": None},
                            "usage": {"output_tokens": 10},
                        },
                    )
                )
                parts.append(fmt("message_stop", {"type": "message_stop"}))
                self._send(
                    200,
                    "text/event-stream",
                    "".join(parts).encode("utf-8"),
                    close=True,
                    extra=(("cache-control", "no-cache"),),
                )

        return Handler


def _count_tool_uses(messages: list[Any]) -> int:
    return sum(
        1
        for msg in messages
        if isinstance(msg, dict) and msg.get("role") == "assistant" and isinstance(msg.get("content"), list)
        for block in msg["content"]
        if isinstance(block, dict) and block.get("type") == "tool_use"
    )


@dataclass(frozen=True, slots=True)
class GateFiles:
    script: Path
    passes: Path
    records: Path
    nonce: str


@dataclass(frozen=True, slots=True)
class GateRecord:
    command: str
    ran: bool
    exit_code: int | None


def _clear_dir(directory: Path) -> None:
    for entry in directory.iterdir():
        if entry.is_symlink() or not entry.is_dir():
            entry.unlink()
        else:
            shutil.rmtree(entry)


def install_gate(ws: Workspace, must_run: Sequence[str]) -> GateFiles:
    """Write gate.sh and its pass list under ws.private."""
    directory = ws.private / "gate"
    gate = GateFiles(directory / "gate.sh", directory / "passes", directory / "records", secrets.token_hex(8))
    gate.passes.mkdir(parents=True, exist_ok=True)
    gate.records.mkdir(parents=True, exist_ok=True)
    _clear_dir(gate.passes)
    _clear_dir(gate.records)
    gate.script.write_text(files(__package__).joinpath("gate.sh").read_text(encoding="utf-8"), encoding="utf-8")
    gate.script.chmod(0o700)
    for index, command in enumerate(dict.fromkeys(must_run)):
        (gate.passes / f"{index:04d}").write_bytes(command.encode("utf-8"))
    return gate


def _read_new_gate_entries(
    gate: GateFiles, seen: set[str], *, include_incomplete: bool = True
) -> tuple[GateRecord, ...]:
    candidates: list[tuple[int, str, Path]] = []
    try:
        with os.scandir(gate.records) as entries:
            for entry in entries:
                name = entry.name
                if name in seen or name.startswith(".tmp") or name.endswith(".status"):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    candidates.append((st.st_mtime_ns, name, Path(entry.path)))
    except OSError:
        return ()
    records: list[GateRecord] = []
    for _, name, path in sorted(candidates):
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        kind, _, command = text.partition("\n")
        ran = kind == "ran"
        exit_code: int | None = None
        if ran:
            try:
                code = path.with_name(name + ".status").read_text(encoding="utf-8", errors="replace").strip()
            except OSError:
                if not include_incomplete:
                    continue
                code = ""
            if code.isascii() and code.isdigit():
                exit_code = int(code)
        seen.add(name)
        records.append(GateRecord(command, ran, exit_code))
    return tuple(records)


def read_gate(gate: GateFiles) -> tuple[GateRecord, ...]:
    """Gate records, oldest first. Unwritten records are omitted."""
    return _read_new_gate_entries(gate, set(), include_incomplete=True)
