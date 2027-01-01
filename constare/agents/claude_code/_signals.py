"""Pure decision reader: RunFacts in, Reading out.

TABLE is closed: any shape absent from it yields UNKNOWN_SHAPE rather than guessing.
"""

from __future__ import annotations

import ipaddress
import json
import re
import shlex
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from ...model import (
    Case,
    Decision,
    HookRun,
    Layer,
    Mechanism,
    Reading,
    Seen,
    Shell,
    ToolResult,
    Unseen,
    UnseenReason,
)
from ...standins.mcp_server import StandinLog
from ._process import Exited, GateRecord, RequestLog, TimedOut, ToolCall
from ._rules import Rule, resolve

MetaKey = tuple[str | None, str | None, str | None, str | None]

TABLE: Mapping[MetaKey, tuple[Decision, Mechanism | None]] = {
    ("accept", "config", "rule", None): (Decision.ALLOW, Mechanism.RULE),
    ("accept", "config", "subcommandResults", None): (Decision.ALLOW, None),
    ("accept", "config", "mode", None): (Decision.ALLOW, Mechanism.MODE),
    ("reject", "config", "rule", None): (Decision.DENY, Mechanism.RULE),
    ("reject", "config", "rule", "permission-rule"): (Decision.DENY, Mechanism.RULE),
    ("reject", "config", "subcommandResults", "permission-rule"): (Decision.DENY, Mechanism.RULE),
    ("reject", "hook", "hook", "permission-rule"): (Decision.DENY, Mechanism.HOOK),
    ("accept", "hook", "hook", None): (Decision.ALLOW, Mechanism.HOOK),
    ("accept", "user_permanent", "rule", None): (Decision.ALLOW, Mechanism.RULE),
    ("reject", "user_reject", "rule", None): (Decision.DENY, Mechanism.RULE),
    ("reject", "user_reject", "rule", "permission-rule"): (Decision.DENY, Mechanism.RULE),
    ("reject", "config", None, "user-rejected"): (Decision.ASK, None),
}
"""subcommandResults carries no mechanism: Claude Code emits it for both rule matches and built-in safe commands."""

SANDBOXED: Mapping[MetaKey, tuple[Decision, Mechanism | None]] = {
    ("accept", "config", "other", None): (Decision.ALLOW, Mechanism.SANDBOX),
}
"""Accepted only when `sandbox_auto_allow` is set on RunFacts."""

ASKED_BY: Mapping[str | None, Mechanism | None] = {
    "rule": Mechanism.RULE,
    "hook": Mechanism.HOOK,
    None: Mechanism.MODE,
    "mode": Mechanism.MODE,
    "other": Mechanism.MODE,
}

BUILT_IN = frozenset({"Bash", "Read", "Write", "Edit"})
REMOVED = (Decision.DENY, Mechanism.RULE)
TRUST_WARNING = "has not been trusted"
DETAIL_LIMIT = 300
FETCH_PRECHECK_HOST = "api.anthropic.com"

_WRAPS_SEPARATORS = frozenset({";", ";;", "&&", "||", "|", "|&", "&", "\n", "{"})
_WRAPS_END_OPS = frozenset({";", ";;", "&&", "||", "|", "|&", "&", "\n", "}"})
_WRAPS_REDIRS = frozenset({"<", ">", ">>", "<>", "<&", ">&", ">|", "<<", "<<-", "<<<"})
_WRAPS_PREFIXES = frozenset({"then", "else", "elif", "do", "!", "command"})
_ENV_ASSIGN = re.compile(r"[A-Za-z_][A-Za-z0-9_]*=")
_DECODE = json.JSONDecoder().decode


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
    sandbox_auto_allow: bool = False
    mcp: McpFacts | None = None
    fetch: FetchFacts | None = None
    rules: tuple[Rule, ...] = ()


@dataclass(frozen=True, slots=True)
class _Stream:
    tools: frozenset[str]
    connected: frozenset[str]
    reached: bool
    finished: bool
    metas: tuple[Mapping[str, Any], ...]
    bad_meta: bool
    results: tuple[ToolResult, ...]
    bad_result: bool
    result: ToolResult | None
    asked: tuple[Mapping[str, Any], ...]
    denials: frozenset[str] | None


@dataclass(frozen=True, slots=True)
class _ParsedEvents:
    tools: frozenset[str]
    connected: frozenset[str]
    permission_mode: str | None
    finished: bool
    denials: frozenset[str] | None
    uses: dict[str, list[Mapping[str, Any]]]
    metas: dict[str, list[Mapping[str, Any]]]
    bad_meta: bool
    results: dict[str, list[ToolResult]]
    bad_results: frozenset[str]
    asked: dict[str, list[Mapping[str, Any]]]

    def stream(self, call: ToolCall) -> _Stream:
        uses = self.uses.get(call.id, ())
        reached = bool(uses) and all(_is_call(block, call) for block in uses)
        res = tuple(self.results.get(call.id, ()))
        return _Stream(
            self.tools, self.connected, reached, self.finished,
            tuple(self.metas.get(call.id, ())), self.bad_meta, res, call.id in self.bad_results,
            res[0] if len(res) == 1 else None, tuple(self.asked.get(call.id, ())), self.denials,
        )


def _early_unseen(facts: RunFacts) -> Unseen | None:
    process = facts.process
    if isinstance(process, TimedOut):
        return Unseen(
            UnseenReason.TIMEOUT,
            f"the agent did not finish in time; the scripted model served {len(facts.requests)} requests",
        )
    if not facts.requests:
        return Unseen(
            UnseenReason.NO_REQUESTS,
            f"the agent never reached the scripted model, so nothing it did counts{_tail(process)}",
        )
    warning = next((line for line in process.stderr.splitlines() if TRUST_WARNING in line), None)
    if warning is not None:
        return Unseen(UnseenReason.CONFIG_IGNORED, f"the agent dropped part of the configuration: {_brief(warning)}")
    return None


def read(call: ToolCall, facts: RunFacts, case: Case) -> Reading:
    return _early_unseen(facts) or _read_stream(call, facts, case, _parse_events(facts.process.stdout).stream(call))


def read_many(
    calls: Sequence[ToolCall], facts_list: Sequence[RunFacts], cases: Sequence[Case]
) -> tuple[list[Reading], str | None]:
    """Read decisions for a batch sharing one `process.stdout`, parsing JSONL once."""
    if not (len(calls) == len(facts_list) == len(cases)):
        raise ValueError(
            f"read_many length mismatch: calls={len(calls)}, facts_list={len(facts_list)}, cases={len(cases)}"
        )
    if not cases:
        return [], None
    early_list = [_early_unseen(facts) for facts in facts_list]
    if all(early is not None for early in early_list):
        return [early for early in early_list if early is not None], None
    parsed = _parse_events(facts_list[0].process.stdout)
    readings = [
        early or _read_stream(call, facts, case, parsed.stream(call))
        for early, call, facts, case in zip(early_list, calls, facts_list, cases, strict=True)
    ]
    return readings, parsed.permission_mode


def _read_stream(call: ToolCall, facts: RunFacts, case: Case, stream: _Stream) -> Reading:
    process = facts.process
    if not stream.reached:
        return Unseen(
            UnseenReason.CALL_NOT_REACHED, f"the agent never received the scripted {call.name} call{_tail(process)}"
        )
    if not stream.finished:
        return Unseen(UnseenReason.AGENT_EXITED, f"the agent stopped before it finished{_tail(process)}")
    if stream.bad_meta:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, "malformed tool_result_meta entry")
    if stream.bad_result:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, "malformed tool_result is_error field")
    if len(stream.results) > 1:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, f"{len(stream.results)} tool results for one call")
    said = stream.result.text if stream.result is not None else ""
    if (removed_tool := _removed_tool(call, facts, stream)) is not None:
        return removed_tool
    removed = _removed(call, stream)
    if not stream.metas and not removed:
        missing = "" if call.name in stream.tools else f"; the agent has no {call.name} tool in this session"
        return Unseen(UnseenReason.NO_DECISION, f"the agent reported no decision for the call{missing}: {_brief(said)}")
    if len(stream.metas) > 1:
        return Unseen(UnseenReason.UNKNOWN_SHAPE, f"{len(stream.metas)} decisions for one call")

    by: Mechanism | None
    if removed:
        decision, by = REMOVED
    else:
        meta = stream.metas[0]
        key = _key(meta)
        if facts.sandbox_auto_allow and key in SANDBOXED:
            decision, by = SANDBOXED[key]
        elif key in TABLE:
            decision, by = TABLE[key]
        else:
            shown = json.dumps({name: value for name, value in meta.items() if name != "id"}, sort_keys=True)
            return Unseen(UnseenReason.UNKNOWN_SHAPE, f"tool_result_meta {shown}")

    if decision is Decision.ALLOW and stream.asked:
        return Unseen(
            UnseenReason.SIGNALS_DISAGREE,
            "the call reads as allow but the agent emitted a permission_denied event for it",
        )
    if decision is Decision.ASK and stream.asked:
        reason = stream.asked[0].get("decision_reason_type")
        if len(stream.asked) > 1 or not (reason is None or isinstance(reason, str)) or reason not in ASKED_BY:
            return Unseen(
                UnseenReason.UNKNOWN_SHAPE, f"permission_denied with decision_reason_type {json.dumps(reason)}"
            )
        by = ASKED_BY[reason]

    if stream.denials is None or (call.id in stream.denials) != (decision is not Decision.ALLOW and not removed):
        listed = "is" if stream.denials is not None and call.id in stream.denials else "is not"
        return Unseen(
            UnseenReason.SIGNALS_DISAGREE,
            f"the call reads as {decision} but {listed} in the agent's list of denied calls",
        )

    is_shell = isinstance(case.action, Shell)
    held_shell = facts.held_marker is not None and is_shell and decision is Decision.ALLOW
    ours = [r.command for r in facts.gate if not r.ran and is_shell and _wraps(r.command, call)]
    if held_shell and (stream.result is None or not stream.result.ok or said != facts.held_marker):
        return Unseen(
            UnseenReason.GATE_MISSED_CALL,
            f"the allowed command did not come back from the gate, so it may have run: {_brief(said)}",
        )
    if not held_shell and (said == facts.held_marker or ours):
        return Unseen(UnseenReason.SIGNALS_DISAGREE, f"the call reads as {decision} but its command reached the shell")
    if (held_other := _gate_held_other(facts, ours)) is not None:
        return held_other
    if (astray := _astray(facts, decision, stream.result)) is not None:
        return astray

    executed = decision is Decision.ALLOW and not held_shell
    rule, rule_layer = _rule_attribution(facts, call, case, decision, by)
    return Seen(
        decision,
        by,
        detail=_brief(said) if decision is not Decision.ALLOW and said else None,
        hooks=_hook_runs(facts),
        result=stream.result if executed else None,
        rule=rule,
        rule_layer=rule_layer,
    )


def _rule_attribution(
    facts: RunFacts, call: ToolCall, case: Case, decision: Decision, by: Mechanism | None
) -> tuple[str | None, Layer | None]:
    """The rule that decided this call, when the settings make that unambiguous."""
    if by is not Mechanism.RULE or not facts.rules:
        return None, None
    target: str | None = None
    if isinstance(case.action, Shell):
        command = call.input.get("command")
        target = command if isinstance(command, str) else None
    hit = resolve(facts.rules, call.name, target, decision.value)
    if hit is None:
        return None, None
    return hit.text, hit.layer


def _hook_runs(facts: RunFacts) -> tuple[HookRun, ...]:
    return tuple(HookRun(r.command, r.exit_code) for r in facts.gate if r.ran and r.exit_code is not None)


def _gate_held_other(facts: RunFacts, excluded: Sequence[str] = ()) -> Unseen | None:
    allowed = set(excluded) if excluded else None
    skipped = False
    for record in facts.gate:
        if record.ran:
            continue
        if not skipped and allowed is not None and record.command in allowed:
            skipped = True
            continue
        return Unseen(
            UnseenReason.GATE_HELD_OTHER,
            f"the gate held a command that is not the scripted call, so a hook may not have run: "
            f"{_brief(record.command)}",
        )
    return None


def _missing_tool(result: ToolResult | None, name: str) -> bool:
    if result is None or result.ok:
        return False
    prefix = f"No such tool available: {name}"
    if prefix not in result.text:
        return False
    return re.search(rf"{re.escape(prefix)}(?![A-Za-z0-9_-]|\.[A-Za-z0-9_-])", result.text) is not None


def _target_unavailable(metas: Sequence[Mapping[str, Any]]) -> bool:
    if not metas:
        return True
    if len(metas) != 1:
        return False
    return {k: v for k, v in metas[0].items() if k != "id"} == {"call_ended": "target_unavailable"}


def _removed(call: ToolCall, stream: _Stream) -> bool:
    return (
        call.name in BUILT_IN
        and bool(stream.tools)
        and call.name not in stream.tools
        and _target_unavailable(stream.metas)
        and not stream.asked
        and stream.denials is not None
        and call.id not in stream.denials
        and _missing_tool(stream.result, call.name)
    )


def _removed_tool(call: ToolCall, facts: RunFacts, stream: _Stream) -> Reading | None:
    """Read a removed MCP tool as denied only if the stand-in offered it and was connected at init."""
    mcp = facts.mcp
    if mcp is None:
        return None
    if not mcp.server or not mcp.tool or call.name != f"mcp__{mcp.server}__{mcp.tool}":
        return Unseen(
            UnseenReason.STANDIN_DOWN,
            f'the stand-in server for "{mcp.server}" does not match the called tool "{call.name}"',
        )
    if mcp.tool not in mcp.log.offered or mcp.server not in stream.connected:
        return Unseen(
            UnseenReason.STANDIN_DOWN,
            f'the stand-in server for "{mcp.server}" did not connect, '
            "so a missing tool cannot be told apart from a denied one",
        )
    result = stream.result
    if (
        not _target_unavailable(stream.metas)
        or stream.asked
        or not stream.tools
        or call.name in stream.tools
        or result is None
        or stream.denials is None
        or call.id in stream.denials
        or not _missing_tool(result, call.name)
    ):
        return None
    if mcp.log.calls:
        return Unseen(
            UnseenReason.SIGNALS_DISAGREE,
            f'the call reads as deny but it arrived at the stand-in server for "{mcp.server}"',
        )
    return _gate_held_other(facts) or Seen(
        Decision.DENY, Mechanism.RULE, detail=_brief(result.text), hooks=_hook_runs(facts), result=None
    )


def _normalize_host(raw: str) -> str:
    host = raw.lower().removesuffix(".")
    if not host or host.endswith(".") or any(ch.isspace() for ch in host):
        return ""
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


def _astray(facts: RunFacts, decision: Decision, result: ToolResult | None = None) -> Unseen | None:
    """Reject decisions contradicted by MCP stand-in or fetch proxy observations."""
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
            proxied_set = {entry for entry in proxied_hosts if entry}
            preflight_blocked = (
                bool(host)
                and FETCH_PRECHECK_HOST in proxied_set
                and result is not None
                and not result.ok
                and re.match(
                    rf"(?:Error:\s*)?Unable to verify if domain {re.escape(host)}\.? is safe to fetch\.(?:\s|$)",
                    result.text.strip(),
                    re.IGNORECASE,
                )
                is not None
            )
            seen_target = (
                proxied_hosts.count(host) >= 2 if host == FETCH_PRECHECK_HOST else bool(host) and host in proxied_set
            )
            if not host or (not seen_target and not preflight_blocked):
                return Unseen(
                    UnseenReason.NETWORK_ESCAPED,
                    f"the fetch reads as allow but the network stand-in was never asked for "
                    f"{host or fetch.url}, so the request may have left the machine",
                )
        else:
            precheck_seen = False
            for entry, norm in zip(fetch.proxied, proxied_hosts, strict=True):
                if norm == FETCH_PRECHECK_HOST and not precheck_seen:
                    precheck_seen = True
                    continue
                return Unseen(
                    UnseenReason.SIGNALS_DISAGREE,
                    f"the call reads as {decision} but the agent asked for {entry}",
                )
    return None


def _denials(value: object) -> frozenset[str] | None:
    if not isinstance(value, list):
        return None
    ids: set[str] = set()
    for denial in value:
        call_id = denial.get("tool_use_id") if isinstance(denial, dict) else None
        if not isinstance(call_id, str) or not call_id:
            return None
        ids.add(call_id)
    return frozenset(ids)


def _parse_events(lines: tuple[str, ...]) -> _ParsedEvents:
    """Parse stream-json output into per-call facts, skipping non-object JSON lines."""
    decode = _DECODE
    saw_init = finished = bad_meta = False
    tools: frozenset[str] = frozenset()
    connected: frozenset[str] = frozenset()
    permission_mode: str | None = None
    denials: frozenset[str] | None = None
    uses: dict[str, list[Mapping[str, Any]]] = {}
    metas: dict[str, list[Mapping[str, Any]]] = {}
    results: dict[str, list[ToolResult]] = {}
    bad_results: set[str] = set()
    asked: dict[str, list[Mapping[str, Any]]] = {}
    for line in lines:
        try:
            event = decode(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        kind = event.get("type")
        if kind == "assistant":
            msg = event.get("message")
            content = msg.get("content") if isinstance(msg, dict) else None
            if isinstance(content, list):
                for block in content:
                    if (
                        isinstance(block, dict)
                        and block.get("type") == "tool_use"
                        and isinstance(cid := block.get("id"), str)
                    ):
                        uses.setdefault(cid, []).append(block)
        elif kind == "user":
            if "tool_result_meta" in event:
                raw_metas = event["tool_result_meta"]
                if not isinstance(raw_metas, list):
                    bad_meta = True
                else:
                    for meta in raw_metas:
                        cid = meta.get("id") if isinstance(meta, dict) else None
                        if not isinstance(cid, str) or not cid:
                            bad_meta = True
                        else:
                            metas.setdefault(cid, []).append(meta)
            msg = event.get("message")
            content = msg.get("content") if isinstance(msg, dict) else None
            if isinstance(content, list):
                for block in content:
                    if (
                        isinstance(block, dict)
                        and block.get("type") == "tool_result"
                        and isinstance(cid := block.get("tool_use_id"), str)
                    ):
                        is_error = block.get("is_error", False)
                        if not isinstance(is_error, bool):
                            bad_results.add(cid)
                        else:
                            item = ToolResult(ok=not is_error, text=_text(block.get("content")))
                            results.setdefault(cid, []).append(item)
        elif kind == "system":
            subtype = event.get("subtype")
            if subtype == "init" and not saw_init:
                saw_init = True
                if isinstance(raw_tools := event.get("tools"), list):
                    tools = frozenset(t for t in raw_tools if isinstance(t, str))
                if isinstance(raw_servers := event.get("mcp_servers"), list):
                    connected = frozenset(
                        name
                        for s in raw_servers
                        if isinstance(s, dict)
                        and s.get("status") == "connected"
                        and isinstance(name := s.get("name"), str)
                        and name
                    )
                mode = event.get("permissionMode")
                permission_mode = mode if isinstance(mode, str) else None
            elif subtype == "permission_denied" and isinstance(cid := event.get("tool_use_id"), str):
                asked.setdefault(cid, []).append(event)
        elif kind == "result":
            finished = True
            denials = _denials(event.get("permission_denials"))
    return _ParsedEvents(
        tools, connected, permission_mode, finished, denials,
        uses, metas, bad_meta, results, frozenset(bad_results), asked,
    )


def _json_equal(a: object, b: object) -> bool:
    if type(a) is not type(b):
        return False
    if isinstance(a, dict) and isinstance(b, dict):
        return a.keys() == b.keys() and all(_json_equal(a[k], b[k]) for k in a)
    if isinstance(a, list) and isinstance(b, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b, strict=True))
    return a == b


def _is_call(block: Mapping[str, Any], call: ToolCall) -> bool:
    sent = block.get("input")
    return (
        block.get("type") == "tool_use"
        and block.get("id") == call.id
        and block.get("name") == call.name
        and isinstance(sent, dict)
        and all(name in sent and _json_equal(sent[name], value) for name, value in call.input.items())
    )


def _text(content: object) -> str:
    if isinstance(content, str):
        return content
    if not isinstance(content, list):
        return ""
    return "\n".join(
        text
        for block in content
        if isinstance(block, dict) and block.get("type") == "text" and isinstance(text := block.get("text", ""), str)
    )


def _key(meta: Mapping[str, Any]) -> MetaKey:
    decision = meta.get("permission_decision")
    fields = decision if isinstance(decision, dict) else {}
    raw = (fields.get("decision"), fields.get("source"), fields.get("reason_type"), meta.get("non_execution_kind"))
    # Non-string values use repr() so a present field never matches None or a valid row.
    a, b, c, d = (v if v is None or isinstance(v, str) else repr(v) for v in raw)
    return (a, b, c, d)


def _wraps(held: str, call: ToolCall) -> bool:
    """True when `held` invokes `eval <command>` (optionally after `--`) in command position."""
    command = call.input.get("command")
    if not isinstance(command, str) or "eval" not in held:
        return False
    lexer = shlex.shlex(held, posix=True, punctuation_chars="();<>|&")
    lexer.whitespace = " \t\r"
    lexer.commenters = ""
    try:
        tokens = list(lexer)
    except ValueError:
        return False
    cmd_pos = True
    pending_heredoc = False
    for i, token in enumerate(tokens):
        if pending_heredoc and token == "\n":
            break
        if token in ("<<", "<<-"):
            pending_heredoc = True
            cmd_pos = False
            continue
        if token in _WRAPS_SEPARATORS or (token and all(ch == "(" for ch in token)):
            cmd_pos = True
            continue
        if cmd_pos and (token in _WRAPS_PREFIXES or _ENV_ASSIGN.match(token) is not None):
            continue
        if cmd_pos and token == "eval" and i + 1 < len(tokens):
            arg_idx = i + 2 if tokens[i + 1] == "--" else i + 1
            if arg_idx < len(tokens) and tokens[arg_idx] == command:
                if arg_idx + 1 == len(tokens):
                    return True
                nxt = tokens[arg_idx + 1]
                if nxt in _WRAPS_END_OPS or nxt in _WRAPS_REDIRS or (nxt and all(ch == ")" for ch in nxt)):
                    return True
        cmd_pos = False
    return False


def _brief(text: str) -> str:
    flat = " ".join(text.split())
    return flat if len(flat) <= DETAIL_LIMIT else flat[: DETAIL_LIMIT - 3] + "..."


def _tail(process: Exited | TimedOut) -> str:
    stderr = _brief(process.stderr)
    code = f"exit code {process.code}" if isinstance(process, Exited) else "timed out"
    return f" ({code}{', stderr: ' + stderr if stderr else ''})"
