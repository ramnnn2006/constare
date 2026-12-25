"""Loopback HTTP proxy that answers 403 to every request and records requested hosts."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import socket
import socketserver
import threading
import time
from types import TracebackType
from typing import Any
from urllib.parse import urlsplit

REFUSAL = b"HTTP/1.1 403 Forbidden\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
READ_TIMEOUT = 5.0
SHUTDOWN_WAIT = 0.5
POLL = 0.01
MAX_REQUEST_LINE = 65536
MAX_HEADERS = 100
MAX_HEADER_BYTES = 65536

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")
_BAD_AUTH_RE = re.compile(r"[@/?#\\ \x00-\x1f\x7f]")
_WS_RE = re.compile(r"\s")


def _strip_line_ending(line: str) -> str:
    return line[:-2] if line.endswith("\r\n") else line[:-1] if line.endswith("\n") else line


def _valid_port(port_str: str) -> bool:
    return bool(port_str) and port_str.isascii() and port_str.isdigit() and 1 <= int(port_str) <= 65535


def _normalize_host(host: str) -> str | None:
    if not host:
        return None
    if ":" in host:
        if "%" in host:
            return None
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            return None
    lowered = host.lower().removesuffix(".")
    if not lowered or lowered.endswith(".") or _WS_RE.search(lowered):
        return None
    if lowered.isascii():
        return lowered
    try:
        return lowered.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return lowered


def _parse_authority(authority: str) -> str | None:
    if not authority or _BAD_AUTH_RE.search(authority):
        return None
    if authority.startswith("["):
        close = authority.find("]")
        if close == -1:
            return None
        host, rest = authority[1:close], authority[close + 1 :]
        if (rest and (not rest.startswith(":") or not _valid_port(rest[1:]))) or ":" not in host:
            return None
        return _normalize_host(host)
    if "[" in authority or "]" in authority:
        return None
    host, sep, port_str = authority.partition(":")
    if sep and (":" in port_str or not _valid_port(port_str)):
        return None
    return _normalize_host(host)


def _read_line(sock: socket.socket, buf: bytearray, deadline: float, limit: int) -> tuple[bytes, bool]:
    while True:
        newline = buf.find(b"\n")
        if newline != -1:
            if newline + 1 > limit:
                return bytes(buf[:limit]), True
            line = bytes(buf[: newline + 1])
            del buf[: newline + 1]
            return line, False
        if len(buf) >= limit:
            return bytes(buf[:limit]), True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("request deadline exceeded")
        sock.settimeout(remaining)
        chunk = sock.recv(min(4096, limit - len(buf)))
        if not chunk:
            line = bytes(buf)
            buf.clear()
            return line, False
        buf.extend(chunk)


def _read_host_header(sock: socket.socket, buf: bytearray, deadline: float) -> str | None:
    host: str | None = None
    total_bytes = 0
    for _ in range(MAX_HEADERS):
        remaining = MAX_HEADER_BYTES - total_bytes
        if remaining <= 0:
            return host
        raw_line, truncated = _read_line(sock, buf, deadline, remaining)
        if not raw_line or truncated:
            return host
        total_bytes += len(raw_line)
        if raw_line in (b"\r\n", b"\n"):
            return host
        if host is None and raw_line[:5].lower() == b"host:":
            host = _parse_authority(_strip_line_ending(raw_line[5:].decode("latin-1")).strip(" \t"))
    return host


def _parse_request_line(request_line: str) -> tuple[str | None, bool]:
    """Return `(host, is_origin_form)` for one HTTP request line."""
    stripped = _strip_line_ending(request_line)
    if _CTRL_RE.search(stripped):
        return None, False
    words = stripped.split(" ")
    if len(words) != 3:
        return None, False
    method, target, version = words
    if not method or not target or not version.startswith("HTTP/") or "\\" in target:
        return None, False
    if method.upper() == "CONNECT":
        return _parse_authority(target), False
    if target.startswith("/"):
        return None, True
    try:
        parsed = urlsplit(target)
    except ValueError:
        return None, False
    if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc:
        return None, False
    _, _, hostport = parsed.netloc.rpartition("@")
    return _parse_authority(hostport), False


def asked_host(request_line: str) -> str | None:
    return _parse_request_line(request_line)[0]


def _join_until(threads: list[threading.Thread], deadline: float) -> None:
    for thread in threads:
        if (remaining := deadline - time.monotonic()) <= 0:
            break
        thread.join(remaining)


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(self, addr: tuple[str, int], handler_class: type[socketserver.BaseRequestHandler]) -> None:
        self.lock = threading.Lock()
        self.closed = False
        self.handlers: set[threading.Thread] = set()
        self.sockets: set[socket.socket] = set()
        super().__init__(addr, handler_class)

    def process_request(self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any) -> None:
        if not isinstance(request, socket.socket):
            return
        with self.lock:
            closed = self.closed
            if not closed:
                self.sockets.add(request)
                thread = threading.Thread(
                    target=self.process_request_thread, args=(request, client_address), daemon=True
                )
                self.handlers.add(thread)
        if closed:
            self.shutdown_request(request)
            return
        try:
            thread.start()
        except BaseException:
            with self.lock:
                self.handlers.discard(thread)
                self.sockets.discard(request)
            self.shutdown_request(request)
            raise

    def process_request_thread(self, request: socket.socket | tuple[bytes, socket.socket], client_address: Any) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            with self.lock:
                self.handlers.discard(threading.current_thread())
                if isinstance(request, socket.socket):
                    self.sockets.discard(request)


class Blackhole:
    """Listens on 127.0.0.1 while entered, answers 403, and records requested hosts."""

    port: int
    hosts: list[str]

    def __init__(self) -> None:
        self.hosts = []
        self._lock = threading.Lock()
        self._server: _Server | None = None
        self._thread: threading.Thread | None = None

    def __enter__(self) -> Blackhole:
        with self._lock:
            if self._server is not None:
                raise RuntimeError("Blackhole is already active")
            hosts: list[str] = []

            class Handler(socketserver.BaseRequestHandler):
                def handle(self) -> None:
                    server = self.server
                    assert isinstance(server, _Server)
                    sock, deadline, buf = self.request, time.monotonic() + READ_TIMEOUT, bytearray()
                    try:
                        raw_line, truncated = _read_line(sock, buf, deadline, MAX_REQUEST_LINE)
                        if not raw_line:
                            return
                        if not truncated:
                            host, is_origin = _parse_request_line(raw_line.decode("latin-1"))
                            if host is None and is_origin:
                                host = _read_host_header(sock, buf, deadline)
                            if host is not None:
                                with server.lock:
                                    if not server.closed:
                                        hosts.append(host)
                        sock.settimeout(READ_TIMEOUT)
                        sock.sendall(REFUSAL)
                    except OSError:
                        pass

            server = _Server(("127.0.0.1", 0), Handler)
            thread = threading.Thread(target=server.serve_forever, args=(POLL,), daemon=True)
            self._server, self._thread = server, thread
        try:
            thread.start()
        except BaseException:
            with self._lock:
                self._server = self._thread = None
            server.server_close()
            raise
        with self._lock:
            self.hosts, self.port = hosts, server.server_address[1]
        return self

    def __exit__(self, t: type[BaseException] | None, e: BaseException | None, tb: TracebackType | None) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = self._thread = None
        if server is None:
            return
        server.shutdown()
        server.server_close()
        if thread is not None:
            thread.join()
        with server.lock:
            handlers = list(server.handlers)
        _join_until(handlers, time.monotonic() + SHUTDOWN_WAIT)
        with server.lock:
            server.closed = True
            sockets = list(server.sockets)
            remaining = [h for h in server.handlers if h.is_alive()]
        for sock in sockets:
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
        _join_until(remaining, time.monotonic() + 0.1)
