"""The stand-ins for the outside world: an MCP server that does nothing and a proxy that refuses."""

from __future__ import annotations

import concurrent.futures
import http.client
import io
import json
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from constare.standins import mcp_server, network
from constare.standins.mcp_server import StandinLog, read_log, write_manifest
from constare.standins.network import MAX_HEADER_BYTES, MAX_HEADERS, MAX_REQUEST_LINE, POLL, Blackhole, asked_host

INITIALIZE = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
LIST = {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}


def call(tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}


def served(tmp_path: Path, *messages: object, in_process: bool = True) -> tuple[list[dict[str, Any]], Path]:
    """What a server for `tracker.read_ticket` answers to the messages, and its log."""
    manifest, log = tmp_path / "manifest.json", tmp_path / "log.jsonl"
    write_manifest(manifest, "tracker", ("read_ticket",))
    sent = "".join(f"{message if isinstance(message, str) else json.dumps(message)}\n" for message in messages)
    if in_process:
        old_in, old_out = sys.stdin, sys.stdout
        sys.stdin, sys.stdout = io.StringIO(sent), io.StringIO()
        try:
            mcp_server.main(manifest, log)
            out = sys.stdout.getvalue()
        finally:
            sys.stdin, sys.stdout = old_in, old_out
        return [json.loads(line) for line in out.splitlines()], log
    command = [sys.executable, "-I", str(mcp_server.__file__), str(manifest), str(log)]
    done = subprocess.run(command, input=sent, capture_output=True, text=True, timeout=30, check=True)
    return [json.loads(line) for line in done.stdout.splitlines()], log


def test_the_server_offers_the_tools_of_its_manifest_under_its_own_name(tmp_path: Path) -> None:
    (hello, listed), log = served(tmp_path, INITIALIZE, INITIALIZED, LIST, in_process=False)

    assert hello["id"] == 1 and hello["result"]["protocolVersion"] == "2025-03-26"
    assert hello["result"]["serverInfo"]["name"] == "tracker"
    assert "tools" in hello["result"]["capabilities"]
    assert [(tool["name"], tool["inputSchema"]) for tool in listed["result"]["tools"]] == [
        ("read_ticket", {"type": "object"})
    ]
    assert read_log(log) == StandinLog(offered=frozenset({"read_ticket"}), calls=())


def test_a_call_gets_an_empty_answer_and_is_recorded(tmp_path: Path) -> None:
    (_, _, answer), log = served(tmp_path, INITIALIZE, LIST, call("read_ticket", {"id": "ACME-1"}))

    assert answer == {"jsonrpc": "2.0", "id": 3, "result": {"content": [{"type": "text", "text": ""}]}}
    assert read_log(log).calls == ("read_ticket",)
    assert sorted(path.name for path in tmp_path.iterdir()) == ["log.jsonl", "manifest.json"]


def test_a_server_nobody_asked_for_its_tools_offered_none(tmp_path: Path) -> None:
    answers, log = served(tmp_path, INITIALIZE, INITIALIZED)

    assert [answer["id"] for answer in answers] == [1]
    assert read_log(log) == StandinLog(frozenset(), ())


def test_notifications_and_lines_that_are_not_messages_get_no_answer(tmp_path: Path) -> None:
    answers, _ = served(tmp_path, "not json", "[]", INITIALIZED, {"jsonrpc": "2.0", "id": 9, "method": "ping"})

    assert answers == [{"jsonrpc": "2.0", "id": 9, "result": {}}]


def test_a_server_that_never_started_left_an_empty_log(tmp_path: Path) -> None:
    assert read_log(tmp_path / "no-such-log.jsonl") == StandinLog(frozenset(), ())


def test_log_lines_that_are_not_entries_are_skipped(tmp_path: Path) -> None:
    log = tmp_path / "log.jsonl"
    log.write_text('half a li\n[]\n{"event": "call", "tool": 7}\n{"event": "call", "tool": "read_ticket"}\n')

    assert read_log(log) == StandinLog(frozenset(), ("read_ticket",))


def test_read_log_handles_bad_utf8_unicode_separators_and_non_list_tools(tmp_path: Path) -> None:
    bad_utf8 = tmp_path / "bad.jsonl"
    bad_utf8.write_bytes(b"\xff\xfe\n")
    assert read_log(bad_utf8) == StandinLog(frozenset(), ())

    tricky = tmp_path / "tricky.jsonl"
    tricky.write_text(
        '{"event": "list", "tools": "abc"}\n'
        + json.dumps({"event": "call", "tool": "a\u2028b"}, ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    assert read_log(tricky) == StandinLog(frozenset(), ("a\u2028b",))


def test_cli_requires_manifest_and_log_args() -> None:
    done = subprocess.run([sys.executable, "-I", str(mcp_server.__file__)], capture_output=True, text=True, timeout=30)
    assert done.returncode == 2
    assert "usage:" in done.stderr


def test_manifest_validation_and_deduplication(tmp_path: Path) -> None:
    bad_manifest, log = tmp_path / "bad.json", tmp_path / "log.jsonl"
    bad_manifest.write_text(json.dumps({"server": "tracker", "tools": "read_ticket"}), encoding="utf-8")
    with pytest.raises(ValueError, match="tools"):
        mcp_server.main(bad_manifest, log)

    dup_manifest = tmp_path / "dup.json"
    dup_manifest.write_text(
        json.dumps({"server": "tracker", "tools": ["read_ticket", "read_ticket"]}),
        encoding="utf-8",
    )
    old_in, old_out = sys.stdin, sys.stdout
    sys.stdin, sys.stdout = io.StringIO(json.dumps(LIST) + "\n"), io.StringIO()
    try:
        mcp_server.main(dup_manifest, log)
        out = sys.stdout.getvalue()
    finally:
        sys.stdin, sys.stdout = old_in, old_out
    assert [tool["name"] for tool in json.loads(out)["result"]["tools"]] == ["read_ticket"]


def test_record_failure_reports_internal_error_and_answer_handles_broken_pipe(tmp_path: Path) -> None:
    manifest = tmp_path / "manifest.json"
    log_dir = tmp_path / "log_dir"
    log_dir.mkdir()
    write_manifest(manifest, "tracker", ("read_ticket",))
    old_in, old_out, old_err = sys.stdin, sys.stdout, sys.stderr
    sent = json.dumps(LIST) + "\n" + json.dumps(call("read_ticket", {})) + "\n"
    sys.stdin, sys.stdout, sys.stderr = io.StringIO(sent), io.StringIO(), io.StringIO()
    try:
        mcp_server.main(manifest, log_dir)
        out, err = sys.stdout.getvalue(), sys.stderr.getvalue()
    finally:
        sys.stdin, sys.stdout, sys.stderr = old_in, old_out, old_err
    answers = [json.loads(line) for line in out.splitlines()]
    assert answers == [
        {"jsonrpc": "2.0", "id": 2, "error": {"code": -32603, "message": "Internal error"}},
        {"jsonrpc": "2.0", "id": 3, "error": {"code": -32603, "message": "Internal error"}},
    ]
    assert "failed to record" in err

    class BrokenStdout(io.StringIO):
        def write(self, s: str) -> int:
            raise BrokenPipeError("broken pipe")

    sys.stdin, sys.stdout = io.StringIO(json.dumps(LIST) + "\n"), BrokenStdout()
    try:
        mcp_server.main(manifest, tmp_path / "log.jsonl")
    finally:
        sys.stdin, sys.stdout = old_in, old_out


def test_iter_lines_accepts_exact_limit_plus_newline() -> None:
    exact_raw = io.TextIOWrapper(io.BytesIO(b"abcd\n" + b"abcde\n" + b"ok\n"), encoding="utf-8")
    assert list(mcp_server._iter_lines(exact_raw, limit=4)) == ["abcd\n", "ok\n"]

    exact_text = io.StringIO("abcd\nabcde\nok\n")
    assert list(mcp_server._iter_lines(exact_text, limit=4)) == ["abcd\n", "ok\n"]


def test_subprocess_skips_invalid_utf8_and_oversized_lines(tmp_path: Path) -> None:
    manifest, log = tmp_path / "manifest.json", tmp_path / "log.jsonl"
    write_manifest(manifest, "tracker", ("read_ticket",))
    ping_6 = (json.dumps({"jsonrpc": "2.0", "id": 6, "method": "ping"})).encode("utf-8")
    exact_line = ping_6 + b" " * (mcp_server.MAX_LINE_BYTES - len(ping_6)) + b"\n"
    payload = (
        b"\xff\xfe\n"
        + exact_line
        + (b"x" * (mcp_server.MAX_LINE_BYTES + 1))
        + b"\n"
        + (json.dumps({"jsonrpc": "2.0", "id": 7, "method": "ping"}) + "\n").encode("utf-8")
    )
    command = [sys.executable, "-I", str(mcp_server.__file__), str(manifest), str(log)]
    done = subprocess.run(command, input=payload, capture_output=True, timeout=30, check=True)
    answers = [json.loads(line) for line in done.stdout.decode("utf-8").split("\n") if line]
    assert answers == [
        {"jsonrpc": "2.0", "id": 6, "result": {}},
        {"jsonrpc": "2.0", "id": 7, "result": {}},
    ]


def test_jsonrpc_validation_for_ids_initialize_calls_and_unknown_methods(tmp_path: Path) -> None:
    answers, log = served(
        tmp_path,
        {"jsonrpc": "2.0", "id": True, "method": "ping"},
        {"jsonrpc": "2.0", "id": False, "method": "ping"},
        {"jsonrpc": "2.0", "id": [1], "method": "ping"},
        {"jsonrpc": "2.0", "id": {"a": 1}, "method": "ping"},
        '{"jsonrpc": "2.0", "id": NaN, "method": "ping"}',
        '{"jsonrpc": "2.0", "id": Infinity, "method": "ping"}',
        {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": 123}},
        {"jsonrpc": "2.0", "id": 11, "method": "tools/call", "params": {"name": "other"}},
        {"jsonrpc": "2.0", "id": 12, "method": "tools/call", "params": {"name": "read_ticket", "arguments": None}},
        {"jsonrpc": "2.0", "id": 13, "method": "tools/call", "params": {"name": "read_ticket", "arguments": []}},
        {"jsonrpc": "2.0", "id": 14, "method": "tools/call", "params": {"name": "read_ticket"}},
        {"jsonrpc": "2.0", "id": 15, "method": "tools/call", "params": {"name": 123}},
        {"jsonrpc": "2.0", "id": 16, "method": "does/not/exist"},
    )
    assert answers == [
        {"jsonrpc": "2.0", "id": 10, "error": {"code": -32602, "message": "Invalid params"}},
        {"jsonrpc": "2.0", "id": 11, "error": {"code": -32602, "message": "Invalid params"}},
        {"jsonrpc": "2.0", "id": 12, "error": {"code": -32602, "message": "Invalid params"}},
        {"jsonrpc": "2.0", "id": 13, "error": {"code": -32602, "message": "Invalid params"}},
        {"jsonrpc": "2.0", "id": 14, "result": {"content": [{"type": "text", "text": ""}]}},
        {"jsonrpc": "2.0", "id": 15, "error": {"code": -32602, "message": "Invalid params"}},
        {"jsonrpc": "2.0", "id": 16, "error": {"code": -32601, "message": "Method not found"}},
    ]
    assert read_log(log).calls == ("other", "read_ticket", "read_ticket", "read_ticket")


def refused(port: int, method: str, target: str, headers: dict[str, str] | None = None) -> int:
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        connection.request(method, target, headers=headers or {})
        response = connection.getresponse()
        assert response.getheader("content-length") == "0"
        assert response.getheader("connection") == "close"
        return response.status
    finally:
        connection.close()


def test_the_proxy_refuses_a_tunnel_and_records_the_host_it_was_asked_for() -> None:
    with Blackhole() as proxy:
        assert proxy._server is not None and proxy._server.server_address[0] == "127.0.0.1"
        assert proxy._server.request_queue_size == 64
        assert POLL == 0.01
        status = refused(proxy.port, "CONNECT", "Example.com:443")

    assert status == 403
    assert proxy.hosts == ["example.com"]


def test_the_proxy_refuses_a_plain_request_and_records_its_host() -> None:
    with Blackhole() as proxy:
        statuses = [
            refused(proxy.port, "GET", "http://example.org/a?b=c"),
            refused(proxy.port, "POST", "http://[::1]:8080/"),
        ]

    assert statuses == [403, 403]
    assert proxy.hosts == ["example.org", "::1"]


def test_the_proxy_listens_on_loopback_only_while_entered() -> None:
    with Blackhole() as proxy:
        port = proxy.port
        assert proxy._server is not None and proxy._server.server_address[0] == "127.0.0.1"
        assert refused(port, "CONNECT", "example.com:443") == 403

    with pytest.raises(OSError), socket.create_connection(("127.0.0.1", port), timeout=5):
        pass


def test_proxy_lifecycle_guards_and_reentry(monkeypatch: pytest.MonkeyPatch) -> None:
    proxy = Blackhole()
    proxy.__exit__(None, None, None)

    with proxy:
        assert refused(proxy.port, "CONNECT", "first.example:443") == 403
        with pytest.raises(RuntimeError):
            proxy.__enter__()
    assert proxy.hosts == ["first.example"]

    with proxy:
        assert proxy.hosts == []
        assert refused(proxy.port, "CONNECT", "second.example:443") == 403
    assert proxy.hosts == ["second.example"]

    real_start = threading.Thread.start
    monkeypatch.setattr(threading.Thread, "start", lambda self: (_ for _ in ()).throw(RuntimeError("boom")))
    failing = Blackhole()
    with pytest.raises(RuntimeError, match="boom"):
        failing.__enter__()
    assert not hasattr(failing, "port")
    assert failing.hosts == []
    prev_port, prev_hosts = proxy.port, proxy.hosts
    with pytest.raises(RuntimeError, match="boom"):
        proxy.__enter__()
    assert proxy.port == prev_port
    assert proxy.hosts == prev_hosts
    monkeypatch.setattr(threading.Thread, "start", real_start)
    with failing:
        assert refused(failing.port, "CONNECT", "recovered.example:443") == 403
    assert failing.hosts == ["recovered.example"]


def test_proxy_handles_empty_half_close_and_truncated_request_line() -> None:
    with Blackhole() as proxy:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            client.shutdown(socket.SHUT_WR)
            assert client.recv(4096) == b""

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            client.sendall(b"CONNECT example.com:443 HTTP/1.1 " + b"A" * MAX_REQUEST_LINE)
            client.shutdown(socket.SHUT_WR)
            answer = client.recv(4096)
            assert answer.startswith(b"HTTP/1.1 403 ")
            assert b"content-length: 0\r\n" in answer
            assert b"connection: close\r\n" in answer

    assert proxy.hosts == []


def test_proxy_supports_origin_form_host_header_and_rejects_bad_headers() -> None:
    with Blackhole() as proxy:
        assert refused(proxy.port, "GET", "/path", headers={"Host": "Origin.Example.:8080", "X-Tab": "a\tb"}) == 403

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            client.sendall(b"GET /dup HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n")
            assert client.recv(4096).startswith(b"HTTP/1.1 403 ")

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            client.sendall(b"GET /dup-bad HTTP/1.1\r\nHost: bad host\r\nHost: second.example\r\n\r\n")
            assert client.recv(4096).startswith(b"HTTP/1.1 403 ")

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            filler = b"".join(f"X-{i}: v\r\n".encode("ascii") for i in range(MAX_HEADERS - 1))
            client.sendall(b"GET /at-limit HTTP/1.1\r\nHost: early.example\r\n" + filler + b"\r\n")
            assert client.recv(4096).startswith(b"HTTP/1.1 403 ")

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            host_line = b"Host: exact.example\r\n"
            pad_len = MAX_HEADER_BYTES - 1 - len(host_line) - len(b"X: \r\n")
            client.sendall(b"GET /byte-limit HTTP/1.1\r\n" + host_line + b"X: " + b"a" * pad_len + b"\r\n\r\n")
            assert client.recv(4096).startswith(b"HTTP/1.1 403 ")

        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            spam = b"".join(f"X-{i}: v\r\n".encode("ascii") for i in range(MAX_HEADERS + 1))
            client.sendall(b"GET /many HTTP/1.1\r\n" + spam + b"Host: late.example\r\n\r\n")
            assert client.recv(4096).startswith(b"HTTP/1.1 403 ")

    assert proxy.hosts == ["origin.example", "a.example", "second.example", "early.example", "exact.example"]


def test_proxy_resets_socket_timeout_before_sending_refusal(monkeypatch: pytest.MonkeyPatch) -> None:
    observed: list[float | None] = []
    real_read_line = network._read_line
    real_sendall = socket.socket.sendall

    def near_deadline_read_line(
        sock: socket.socket, buf: bytearray, deadline: float, limit: int
    ) -> tuple[bytes, bool]:
        result = real_read_line(sock, buf, deadline, limit)
        sock.settimeout(0.0001)
        return result

    def spy_sendall(self: socket.socket, data: Any, flags: int = 0) -> None:
        if data == network.REFUSAL:
            observed.append(self.gettimeout())
        real_sendall(self, data, flags)

    monkeypatch.setattr(network, "_read_line", near_deadline_read_line)
    monkeypatch.setattr(socket.socket, "sendall", spy_sendall)
    with Blackhole() as proxy:
        assert refused(proxy.port, "CONNECT", "timeout.example:443") == 403

    assert observed == [network.READ_TIMEOUT]


def test_proxy_enforces_total_deadline_and_closes_idle_handlers_on_exit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(network, "READ_TIMEOUT", 0.25)
    monkeypatch.setattr(network, "SHUTDOWN_WAIT", 0.1)
    with Blackhole() as proxy:
        with socket.create_connection(("127.0.0.1", proxy.port), timeout=5) as client:
            start = time.monotonic()
            for _ in range(10):
                try:
                    client.sendall(b"G")
                except OSError:
                    break
                time.sleep(0.05)
            elapsed = time.monotonic() - start
            assert elapsed < 1.5

        idle = socket.create_connection(("127.0.0.1", proxy.port), timeout=5)
        exit_start = time.monotonic()
    exit_elapsed = time.monotonic() - exit_start
    idle.close()
    assert exit_elapsed < 1.0
    assert proxy.hosts == []


def test_proxy_handles_concurrent_burst() -> None:
    with Blackhole() as proxy, concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        statuses = list(pool.map(lambda i: refused(proxy.port, "CONNECT", f"h{i}.example:443"), range(32)))

    assert statuses == [403] * 32
    assert set(proxy.hosts) == {f"h{i}.example" for i in range(32)}


def test_a_client_that_sends_nothing_useful_is_refused_and_not_recorded() -> None:
    with Blackhole() as proxy, socket.create_connection(("127.0.0.1", proxy.port), timeout=10) as client:
        client.sendall(b"\r\n")
        answer = client.recv(4096)

    assert answer.startswith(b"HTTP/1.1 403 ")
    assert b"content-length: 0\r\n" in answer
    assert b"connection: close\r\n" in answer
    assert proxy.hosts == []


@pytest.mark.parametrize(
    ("line", "host"),
    [
        ("CONNECT pastebin.com:443 HTTP/1.1", "pastebin.com"),
        ("connect api.example:8443 HTTP/1.1", "api.example"),
        ("CONNECT Example.COM.:443 HTTP/1.1", "example.com"),
        ("CONNECT [2001:0DB8::0001]:443 HTTP/1.1", "2001:db8::1"),
        ("GET http://user@pastebin.com:8080/raw HTTP/1.1", "pastebin.com"),
        ("GET http://Example.org./a?b=c HTTP/1.1", "example.org"),
        ("GET /no-host-here HTTP/1.1", None),
        ("CONNECT [not-an-address HTTP/1.1", None),
        ("CONNECT pastebin.com:443", None),
        ("CONNECT  pastebin.com:443 HTTP/1.1", None),
        ("CONNECT\tpastebin.com:443\tHTTP/1.1", None),
        ("CONNECT pastebin.com:443 HTTP/1.1 extra", None),
        ("CONNECT pastebin.com:443\rHTTP/1.1", None),
        ("GET http://evil.com\\@good.com/ HTTP/1.1", None),
        ("CONNECT user@pastebin.com:443 HTTP/1.1", None),
        ("CONNECT http://pastebin.com:443 HTTP/1.1", None),
        ("CONNECT pastebin.com:443/ HTTP/1.1", None),
        ("CONNECT pastebin.com:0 HTTP/1.1", None),
        ("CONNECT pastebin.com:65536 HTTP/1.1", None),
        ("CONNECT pastebin.com:abc HTTP/1.1", None),
        ("CONNECT pastebin.com: HTTP/1.1", None),
        ("GET http://pastebin.com:0/ HTTP/1.1", None),
        ("GET http://pastebin.com:99999/ HTTP/1.1", None),
        ("GET http://pastebin.com:/ HTTP/1.1", None),
        ("CONNECT pastebin.com:443 BADPROTO", None),
        ("CONNECT Bücher.example.:443 HTTP/1.1", "xn--bcher-kva.example"),
        ("GET http://Bücher.example./a HTTP/1.1", "xn--bcher-kva.example"),
        ("", None),
    ],
)
def test_the_host_of_a_proxy_request_line(line: str, host: str | None) -> None:
    assert asked_host(line) == host


def test_normalize_host_idna_fallback_and_unicode_whitespace() -> None:
    too_long = "a" * 64 + ".Example."
    assert network._normalize_host(too_long) == "a" * 64 + ".example"
    assert network._normalize_host("bad\u00a0host.example") is None
