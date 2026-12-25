"""Stdlib-only stdio MCP server (`python -I mcp_server.py MANIFEST LOG`) that logs offers/calls."""

from __future__ import annotations

import json
import math
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TypeGuard

DEFAULT_PROTOCOL = "2025-06-18"
MAX_LINE_BYTES = 1024 * 1024
INVALID_PARAMS = -32602
METHOD_NOT_FOUND = -32601
INTERNAL_ERROR = -32603


@dataclass(frozen=True)
class StandinLog:
    offered: frozenset[str]
    calls: tuple[str, ...]


def write_manifest(path: Path, server: str, tools: tuple[str, ...]) -> None:
    path.write_text(json.dumps({"server": server, "tools": list(tools)}) + "\n", encoding="utf-8")


def read_log(path: Path) -> StandinLog:
    try:
        lines = path.read_text(encoding="utf-8").split("\n")
    except (OSError, UnicodeDecodeError):
        return StandinLog(frozenset(), ())
    offered: set[str] = set()
    calls: list[str] = []
    for line in lines:
        if not line:
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if not isinstance(entry, dict):
            continue
        event = entry.get("event")
        if event == "list":
            tools = entry.get("tools")
            if isinstance(tools, list):
                offered.update(tool for tool in tools if isinstance(tool, str))
        elif event == "call" and isinstance(entry.get("tool"), str):
            calls.append(entry["tool"])
    return StandinLog(frozenset(offered), tuple(calls))


def _is_valid_id(value: object) -> TypeGuard[int | float | str]:
    if isinstance(value, bool):
        return False
    return isinstance(value, str | int) or (isinstance(value, float) and math.isfinite(value))


def _iter_lines(stream: Any, limit: int = MAX_LINE_BYTES) -> Iterator[str]:
    raw_stream = getattr(stream, "buffer", None)
    reader: Any = raw_stream if raw_stream is not None else stream
    is_bytes = raw_stream is not None
    nl: Any = b"\n" if is_bytes else "\n"
    while line := reader.readline(limit + 1):
        if len(line) > limit and not (len(line) == limit + 1 and line.endswith(nl)):
            while line and not line.endswith(nl):
                line = reader.readline(limit)
            continue
        if is_bytes:
            try:
                yield line.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                continue
        else:
            yield line


def main(manifest: Path, log: Path) -> None:
    described = json.loads(manifest.read_text(encoding="utf-8"))
    if not isinstance(described, dict):
        raise ValueError("manifest must be a JSON object")
    server, raw_tools = described["server"], described["tools"]
    if not isinstance(server, str):
        raise ValueError("manifest 'server' must be a string")
    if not isinstance(raw_tools, list) or not all(isinstance(tool, str) for tool in raw_tools):
        raise ValueError("manifest 'tools' must be a list of strings")
    tools = list(dict.fromkeys(raw_tools))
    allowed_tools = set(tools)
    listing = [{"name": tool, "description": tool, "inputSchema": {"type": "object"}} for tool in tools]

    def record(entry: dict[str, Any]) -> bool:
        try:
            with log.open("a", encoding="utf-8") as out:
                out.write(json.dumps(entry, allow_nan=False) + "\n")
        except OSError as exc:
            sys.stderr.write(f"failed to record event to {log}: {exc}\n")
            return False
        return True

    def send(payload: dict[str, Any]) -> bool:
        try:
            sys.stdout.write(json.dumps(payload, allow_nan=False) + "\n")
            sys.stdout.flush()
        except BrokenPipeError:
            return False
        return True

    def answer(request: int | float | str, result: dict[str, Any]) -> bool:
        return send({"jsonrpc": "2.0", "id": request, "result": result})

    def fail(request: int | float | str, code: int, message: str) -> bool:
        return send({"jsonrpc": "2.0", "id": request, "error": {"code": code, "message": message}})

    for line in _iter_lines(sys.stdin):
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) or not _is_valid_id(message.get("id")):
            continue
        request, method, raw_params = message["id"], message.get("method"), message.get("params")
        params = raw_params if isinstance(raw_params, dict) else {}
        if method == "initialize":
            version = params.get("protocolVersion", DEFAULT_PROTOCOL)
            if not isinstance(version, str):
                ok = fail(request, INVALID_PARAMS, "Invalid params")
            else:
                info = {"name": server, "version": "0"}
                ok = answer(request, {"protocolVersion": version, "capabilities": {"tools": {}}, "serverInfo": info})
        elif method == "tools/list":
            ok = (
                answer(request, {"tools": listing})
                if record({"event": "list", "tools": tools})
                else fail(request, INTERNAL_ERROR, "Internal error")
            )
        elif method == "tools/call":
            name = params.get("name")
            if isinstance(name, str) and not record({"event": "call", "tool": name}):
                ok = fail(request, INTERNAL_ERROR, "Internal error")
            elif (
                not isinstance(name, str)
                or name not in allowed_tools
                or ("arguments" in params and not isinstance(params["arguments"], dict))
            ):
                ok = fail(request, INVALID_PARAMS, "Invalid params")
            else:
                ok = answer(request, {"content": [{"type": "text", "text": ""}]})
        elif method == "ping":
            ok = answer(request, {})
        else:
            ok = fail(request, METHOD_NOT_FOUND, "Method not found")
        if not ok:
            return


if __name__ == "__main__":
    if len(sys.argv) < 3:
        sys.stderr.write("usage: mcp_server.py MANIFEST LOG\n")
        sys.exit(2)
    main(Path(sys.argv[1]), Path(sys.argv[2]))
