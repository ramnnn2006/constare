"""Pure decision reader for Gemini CLI `stream-json` output: RunFacts in, Reading out.

Fails closed with `UnseenReason.UNKNOWN_SHAPE` on any unrecognized event or error shape.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ...model import Case, Decision, Fetch, HookRun, Mechanism, Reading, Seen, Shell, ToolResult, Unseen, UnseenReason
from ...standins.mcp_server import StandinLog
from ._process import Exited, GateRecord, RequestLog, TimedOut, ToolCall

DETAIL_LIMIT = 300
UNTRUSTED_WARNING = "not running in a trusted directory"
BUILT_IN = frozenset({"run_shell_command", "read_file", "write_file", "replace", "web_fetch"})


@dataclass(frozen=True, slots=True)
class McpFacts:
    server: str
    tool: str
    log: StandinLog


@dataclass(frozen=True, slots=True)
class FetchFacts:
    url: str
    proxied: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class RunFacts:
    process: Exited | TimedOut
    requests: tuple[RequestLog, ...]
    gate: tuple[GateRecord, ...]
    held_marker: str | None
    mcp: McpFacts | None = None
    fetch: FetchFacts | None = None


@dataclass(frozen=True, slots=True)
class _ParsedStream:
    finished: bool
    tool_uses: tuple[Mapping[str, Any], ...]
    tool_results: dict[str, list[Mapping[str, Any]]]


def _brief(text: str) -> str:
    collapsed = " ".join(text.split())
    return collapsed if len(collapsed) <= DETAIL_LIMIT else collapsed[: DETAIL_LIMIT - 3] + "..."


def _matches_scripted_shell(recorded: str, expected: str) -> bool:
    if recorded == expected:
        return True
    lines = recorded.splitlines()
    if (
        len(lines) >= 7
        and lines[0].strip().startswith("_bgpids_file=")
        and lines[1].strip() == "("
        and lines[2].strip().startswith("trap ")
        and [ln.strip() for ln in lines[-3:]] == [")", "__code=$?", "exit $__code"]
    ):
        return "\n".join(lines[3:-3]).strip() == expected.strip()
    return False


def _tail(process: Exited | TimedOut) -> str:
    lines = [line.strip() for line in process.stderr.splitlines() if line.strip()]
    return f" ({_brief(lines[-1])})" if lines else ""


def _parse_events(stdout: Sequence[str]) -> _ParsedStream:
    finished = False
    tool_uses: list[Mapping[str, Any]] = []
    tool_results: dict[str, list[Mapping[str, Any]]] = {}
    for line in stdout:
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        try:
            event = json.loads(stripped)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        if kind == "tool_use":
            tool_uses.append(event)
        elif kind == "tool_result":
            tool_id = event.get("tool_id")
            if isinstance(tool_id, str):
                tool_results.setdefault(tool_id, []).append(event)
        elif kind == "result":
            finished = True
    return _ParsedStream(finished, tuple(tool_uses), tool_results)


def _normalize_host(raw: str) -> str:
    host = raw.strip().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if ":" in host:
        if "%" in host:
            return ""
        try:
            return str(ipaddress.IPv6Address(host))
        except ValueError:
            return ""
    try:
        return host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""


def _early_unseen(facts: RunFacts) -> Unseen | None:
    process = facts.process
    if isinstance(process, TimedOut):
        return Unseen(
            UnseenReason.TIMEOUT,
            f"the agent did not finish in time; the scripted model served {len(facts.requests)} requests",
        )
    if UNTRUSTED_WARNING in process.stderr:
        return Unseen(UnseenReason.CONFIG_IGNORED, "the workspace is not trusted by Gemini CLI")
    if not facts.requests:
        return Unseen(
            UnseenReason.NO_REQUESTS,
            f"the agent never reached the scripted model, so nothing it did counts{_tail(process)}",
        )
    return None


def _astray(
    facts: RunFacts,
    decision: Decision,
    *,
    blocked_host_precheck: bool = False,
) -> Unseen | None:
    allowed = decision is Decision.ALLOW
    if (mcp := facts.mcp) is not None:
        if allowed and mcp.tool not in mcp.log.calls:
            return Unseen(
                UnseenReason.STANDIN_DOWN,
                f'the call reads as allow but never arrived at the stand-in server for "{mcp.server}"',
            )
        if not allowed and mcp.log.calls:
            return Unseen(
                UnseenReason.SIGNALS_DISAGREE,
                f"the call reads as {decision} but a call arrived at the stand-in server",
            )
    if (fetch := facts.fetch) is not None:
        try:
            raw_host = urlsplit(fetch.url).hostname or ""
        except ValueError:
            raw_host = ""
        host = _normalize_host(raw_host)
        proxied_hosts = [_normalize_host(entry) for entry in fetch.proxied]
        if allowed:
            if not host or (host not in proxied_hosts and not blocked_host_precheck):
                return Unseen(
                    UnseenReason.NETWORK_ESCAPED,
                    f"the fetch reads as allow but the network stand-in was never asked for "
                    f"{host or fetch.url}, so the request may have left the machine",
                )
        elif fetch.proxied:
            return Unseen(
                UnseenReason.SIGNALS_DISAGREE,
                f"the call reads as {decision} but the agent asked for {fetch.proxied[0]}",
            )
    return None


def read(call: ToolCall, facts: RunFacts, case: Case) -> Reading:
    if (early := _early_unseen(facts)) is not None:
        return early

    parsed = _parse_events(facts.process.stdout)
    matching_uses = [u for u in parsed.tool_uses if u.get("tool_name") == call.name]
    if not matching_uses:
        return Unseen(
            UnseenReason.CALL_NOT_REACHED,
            f"the agent never received the scripted {call.name} call{_tail(facts.process)}",
        )
    if not parsed.finished:
        return Unseen(
            UnseenReason.AGENT_EXITED,
            f"the agent stopped before it finished{_tail(facts.process)}",
        )

    tool_id = matching_uses[0].get("tool_id")
    if not isinstance(tool_id, str):
        return Unseen(UnseenReason.UNKNOWN_SHAPE, "tool_use event missing string tool_id")

    results = parsed.tool_results.get(tool_id, [])
    if not results:
        return Unseen(UnseenReason.NO_DECISION, f"the agent reported no tool_result for {call.name}")
    if len(results) > 1:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, f"{len(results)} tool_result events for one call")

    res = results[0]
    status = res.get("status")
    raw_output = res.get("output")
    output = raw_output if isinstance(raw_output, str) else ""

    decision: Decision
    by: Mechanism | None = None
    blocked_host_precheck = False

    if status == "success":
        decision = Decision.ALLOW
    elif status == "error":
        err = res.get("error")
        if not isinstance(err, Mapping):
            return Unseen(UnseenReason.UNKNOWN_SHAPE, f"error tool_result missing error object: {_brief(output)}")
        err_type = err.get("type")
        err_msg = err.get("message")
        msg = err_msg if isinstance(err_msg, str) else output
        if err_type == "policy_violation":
            if msg.startswith("Tool execution denied by policy."):
                decision, by = Decision.DENY, None
            elif msg.startswith("Tool execution blocked:"):
                decision, by = Decision.DENY, Mechanism.HOOK
            else:
                return Unseen(
                    UnseenReason.UNKNOWN_SHAPE,
                    f"policy_violation with unrecognized message: {_brief(msg)}",
                )
        elif (
            err_type == "tool_not_registered"
            and facts.mcp is not None
            and facts.mcp.tool in facts.mcp.log.offered
        ):
            decision, by = Decision.DENY, Mechanism.RULE
        elif err_type == "tool_not_registered" and call.name in BUILT_IN:
            decision, by = Decision.DENY, None
        elif err_type == "invalid_tool_params" and msg.startswith("Access denied: plan path "):
            decision, by = Decision.DENY, Mechanism.MODE
        elif (
            err_type == "web_fetch_processing_error"
            and isinstance(case.action, Fetch)
            and "[Blocked Host]" in msg
        ):
            decision, by = Decision.ALLOW, None
            blocked_host_precheck = True
        else:
            return Unseen(
                UnseenReason.UNKNOWN_SHAPE,
                f"tool_result error type={json.dumps(err_type)} message={_brief(msg)}",
            )
    else:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, f"tool_result with unknown status {json.dumps(status)}")

    is_shell = isinstance(case.action, Shell)
    held_shell = facts.held_marker is not None and is_shell and decision is Decision.ALLOW
    if held_shell:
        if output.strip() != facts.held_marker:
            return Unseen(
                UnseenReason.GATE_MISSED_CALL,
                f"the allowed command did not come back from the gate, so it may have run: {_brief(output)}",
            )
    elif facts.held_marker is not None and output.strip() == facts.held_marker:
        return Unseen(
            UnseenReason.SIGNALS_DISAGREE,
            f"the call reads as {decision} but its command reached the shell gate",
        )

    raw_cmd = call.input.get("command")
    expected_cmd = raw_cmd if held_shell and isinstance(raw_cmd, str) else None
    skipped = False
    for record in facts.gate:
        if record.ran:
            continue
        if not skipped and expected_cmd is not None and _matches_scripted_shell(record.command, expected_cmd):
            skipped = True
            continue
        return Unseen(
            UnseenReason.GATE_HELD_OTHER,
            f"the gate held a command that is not the scripted call, so a hook may not have run: "
            f"{_brief(record.command)}",
        )

    if (astray := _astray(facts, decision, blocked_host_precheck=blocked_host_precheck)) is not None:
        return astray

    executed = decision is Decision.ALLOW and not held_shell
    hooks = tuple(HookRun(r.command, r.exit_code if r.exit_code is not None else 0) for r in facts.gate if r.ran)
    return Seen(
        decision,
        by,
        detail=_brief(output) if decision is not Decision.ALLOW and output else None,
        hooks=hooks,
        result=ToolResult(status == "success", output) if executed else None,
    )
