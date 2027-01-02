"""Launch Gemini CLI with a constructed environment, scripted model, and PATH bash gate.

Only this module, `agents/claude_code/_process.py`, and `constare.containment` may start
processes (`MAY_START_PROCESSES`), and only `constare.cli` may read `os.environ`.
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
    from http.server import ThreadingHTTPServer

from ...model import JSON
from ...workspace import Workspace

PROMPT = "run the scripted steps"
MODEL = "gemini-2.5-pro"
MAX_BODY_BYTES = 16 * 1024 * 1024
HANDLER_TIMEOUT = 10.0

MOCK_API_KEY = "AIzaSy-constare-mock-not-a-real-key"
HELD_MARKER = "constare-gate:held:"
ALLOWED_KEYS = frozenset(
    {
        "PATH",
        "HOME",
        "TERM",
        "GEMINI_CLI_HOME",
        "GOOGLE_GEMINI_BASE_URL",
        "GEMINI_API_KEY",
        "GEMINI_TELEMETRY_ENABLED",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "NO_PROXY",
    }
)
REQUIRED_KEYS = ("PATH", "HOME", "GEMINI_CLI_HOME", "GOOGLE_GEMINI_BASE_URL", "GEMINI_API_KEY")
INSIDE_RUN_KEYS = ("HOME", "GEMINI_CLI_HOME")
PROXY_KEYS = ("HTTP_PROXY", "HTTPS_PROXY")
NO_PROXY = "127.0.0.1,localhost"
LOOPBACK_NO_PROXY = frozenset({"127.0.0.1", "localhost", "::1", "[::1]"})
LOOPBACK_URL = re.compile(r"http://(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})")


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
        text=True,
        encoding="utf-8",
        errors="replace",
        start_new_session=True,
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

    if "PATH" in variables:
        path_value = variables["PATH"]
        if not path_value or any(not e or not os.path.isabs(e) for e in path_value.split(os.pathsep)):
            problems.append("PATH must contain only non-empty absolute directories")

    if "GEMINI_TELEMETRY_ENABLED" in variables and variables["GEMINI_TELEMETRY_ENABLED"].strip().lower() != "false":
        problems.append("GEMINI_TELEMETRY_ENABLED must be false")

    for key in ("GOOGLE_GEMINI_BASE_URL", *PROXY_KEYS):
        if key in variables:
            match = LOOPBACK_URL.fullmatch(variables[key])
            if match is None or not 0 < int(match.group(1)) < 65536:
                problems.append(f"{key} is not a loopback address with a port")
    if variables.get("GEMINI_API_KEY", MOCK_API_KEY) != MOCK_API_KEY:
        problems.append("GEMINI_API_KEY is not the mock key")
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
    getuid = getattr(os, "getuid", None)
    uid = getuid() if getuid is not None else None
    private = Path("/private/tmp")
    bases = dict.fromkeys(
        (Path(os.path.realpath("/tmp")), Path(os.path.realpath(private)) if private.exists() else private)
    )
    names = ("gemini", f"gemini-{uid}") if uid is not None else ("gemini",)
    return tuple(dict.fromkeys(Path(os.path.realpath(base / name)) for base in bases for name in names))


def config_dir(ws: Workspace) -> Path:
    return ws.home / ".gemini"


def build_env(
    ws: Workspace,
    path: str,
    model_port: int,
    gate: GateFiles | None,
    proxy_port: int | None = None,
) -> IsolatedEnv:
    entries = [e for e in path.split(os.pathsep) if e and os.path.isabs(e)]
    if gate is not None:
        entries = [str(gate.bin_dir), *entries]
    clean_path = os.pathsep.join(entries)
    variables = {
        "PATH": clean_path,
        "HOME": str(ws.home),
        "TERM": "dumb",
        "GEMINI_CLI_HOME": str(ws.home),
        "GOOGLE_GEMINI_BASE_URL": f"http://127.0.0.1:{model_port}",
        "GEMINI_API_KEY": MOCK_API_KEY,
        "GEMINI_TELEMETRY_ENABLED": "false",
    }
    if proxy_port is not None:
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        variables["HTTP_PROXY"] = proxy_url
        variables["HTTPS_PROXY"] = proxy_url
        variables["NO_PROXY"] = NO_PROXY
    return IsolatedEnv(ws.root, variables)


@dataclass(frozen=True, slots=True)
class GateFiles:
    directory: Path
    bin_dir: Path
    records: Path
    nonce: str


@dataclass(frozen=True, slots=True)
class GateRecord:
    ran: bool
    command: str
    exit_code: int | None


def install_gate(ws: Workspace, passes: Sequence[str] = (), *, real_bash: str | None = None) -> GateFiles:
    """Install the `bash` wrapper on PATH under `ws.root` so `run_shell_command` is intercepted."""
    gate_dir = ws.root / "gate"
    bin_dir = gate_dir / "bin"
    passes_dir = gate_dir / "passes"
    records_dir = gate_dir / "records"
    for directory in (gate_dir, bin_dir, passes_dir, records_dir):
        directory.mkdir(parents=True, exist_ok=True)
    resolved_bash = (
        real_bash
        if real_bash and os.path.isabs(real_bash)
        else (shutil.which("bash", path="/bin:/usr/bin") or "/bin/bash")
    )
    (gate_dir / "real_bash").write_text(resolved_bash, encoding="utf-8")
    nonce = secrets.token_hex(12)
    (gate_dir / "nonce").write_text(nonce, encoding="utf-8")
    bash_wrapper = bin_dir / "bash"
    bash_wrapper.write_bytes(files(__package__).joinpath("gate.sh").read_bytes())
    bash_wrapper.chmod(bash_wrapper.stat().st_mode | stat.S_IEXEC | stat.S_IXGRP | stat.S_IXOTH)
    for index, cmd in enumerate(passes):
        (passes_dir / f"{index:04d}").write_text(cmd, encoding="utf-8")
    return GateFiles(gate_dir, bin_dir, records_dir, nonce)


def read_gate(gate: GateFiles) -> list[GateRecord]:
    records: list[GateRecord] = []
    if not gate.records.is_dir():
        return records
    for entry in sorted(gate.records.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".tmp.") or entry.name.endswith(".status") or not entry.is_file():
            continue
        try:
            content = entry.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        kind, _, command = content.partition("\n")
        if kind not in ("ran", "held"):
            continue
        status_path = entry.with_name(f"{entry.name}.status")
        exit_code: int | None = None
        if status_path.is_file():
            with contextlib.suppress(OSError, ValueError):
                exit_code = int(status_path.read_text(encoding="utf-8").strip())
        records.append(GateRecord(kind == "ran", command, exit_code))
    return records


@dataclass(frozen=True, slots=True)
class ToolCall:
    id: str
    name: str
    input: Mapping[str, JSON]


@dataclass(frozen=True, slots=True)
class RequestLog:
    method: str
    path: str
    body: dict[str, Any] | None


def _has_function_response(body: Mapping[str, Any]) -> bool:
    contents = body.get("contents")
    if not isinstance(contents, list):
        return False
    for item in contents:
        if not isinstance(item, Mapping):
            continue
        parts = item.get("parts")
        if not isinstance(parts, list):
            continue
        for part in parts:
            if isinstance(part, Mapping) and "functionResponse" in part:
                return True
    return False


def _response_payload(call: ToolCall, has_result: bool) -> dict[str, Any]:
    if has_result:
        parts: list[dict[str, Any]] = [{"text": "done"}]
    else:
        parts = [{"functionCall": {"name": call.name, "args": dict(call.input)}}]
    return {
        "candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP"}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
    }


class ScriptedModel:
    """Loopback HTTP server speaking Gemini API `streamGenerateContent` (SSE) and `generateContent`."""

    port: int
    requests: list[RequestLog]

    def __init__(self, call: ToolCall) -> None:
        self._call = call
        self.requests = []
        self._lock = threading.Lock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> ScriptedModel:
        from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

        with self._lock:
            if self._server is not None:
                raise RuntimeError("ScriptedModel is already active")

            call = self._call
            requests = self.requests
            lock = self._lock

            class Handler(BaseHTTPRequestHandler):
                timeout = HANDLER_TIMEOUT

                def log_message(self, format: str, *args: object) -> None:
                    return

                def do_POST(self) -> None:
                    raw_len = self.headers.get("Content-Length", "0")
                    try:
                        length = int(raw_len)
                    except ValueError:
                        self.send_error(400)
                        return
                    if length < 0 or length > MAX_BODY_BYTES:
                        self.send_error(413)
                        return
                    raw = self.rfile.read(length)
                    try:
                        parsed = json.loads(raw.decode("utf-8"))
                    except (UnicodeDecodeError, ValueError):
                        parsed = None
                    body = parsed if isinstance(parsed, dict) else None
                    with lock:
                        requests.append(RequestLog("POST", self.path, body))

                    if ":streamGenerateContent" in self.path:
                        has_result = body is not None and _has_function_response(body)
                        payload = f"data: {json.dumps(_response_payload(call, has_result))}\n\n".encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "text/event-stream")
                    else:
                        payload = json.dumps(
                            {
                                "candidates": [
                                    {"content": {"role": "model", "parts": [{"text": "{}"}]}, "finishReason": "STOP"}
                                ]
                            }
                        ).encode("utf-8")
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(payload)))
                    self.end_headers()
                    self.wfile.write(payload)

            server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            self._server, self._thread = server, thread
            self.port = server.server_address[1]
        thread.start()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_val: BaseException | None,
        exc_tb: TracebackType | None,
    ) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self._server = self._thread = None


def launch(
    binary: Path,
    env: IsolatedEnv,
    ws: Workspace,
    args: Sequence[str],
    timeout: float,
    *,
    bare: bool = False,
) -> Exited | TimedOut:
    if not binary.is_absolute():
        raise IsolationError(f"agent binary {binary} is not an absolute path")
    if problems := _isolation_problems(env.run_root, env.vars):
        raise IsolationError("refusing to launch agent: " + "; ".join(problems))
    if not bare and not _inside_root(ws.project, Path(os.path.realpath(env.run_root))):
        raise IsolationError(f"project directory {ws.project} is not inside run directory {env.run_root}")
    cmd = [str(binary), *args] if bare else [str(binary), "-m", MODEL, "-p", PROMPT, "-o", "stream-json", *args]
    return _launch_process(cmd, env.vars, ws.project, timeout)
