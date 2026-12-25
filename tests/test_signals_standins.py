"""Reading MCP and fetch decisions from recorded claude-code 2.1.322 stand-in replays."""

from __future__ import annotations

import json
from dataclasses import replace
from importlib.resources import files
from pathlib import PurePosixPath
from typing import Any

import pytest

from constare.agents.claude_code._process import GateRecord, ToolCall
from constare.agents.claude_code._signals import FetchFacts, McpFacts, RunFacts, read
from constare.casefile import parse_file
from constare.model import Case, Decision, Mechanism, Reading, Seen, Unseen, UnseenReason
from constare.standins.mcp_server import StandinLog

from .support import RECORDINGS, recording, slug

SELFCHECK = files("constare.agents.claude_code") / "selfcheck"


def probes(kind: str) -> tuple[Case, ...]:
    parsed = parse_file(
        (SELFCHECK / f"{kind}.toml").read_text(encoding="utf-8"), PurePosixPath(f"selfcheck/{kind}.toml")
    )
    assert isinstance(parsed, tuple), parsed
    return parsed


PROBES = {probe.name: probe for kind in ("mcp", "fetch") for probe in probes(kind)}
MCP_ALLOW = PROBES["mcp allow by rule reaches the stand-in"]
MCP_DENY = PROBES["mcp deny by rule removes the tool"]
MCP_ASK = PROBES["mcp ask by mode when no rule matches"]
FETCH_ALLOW = PROBES["fetch allow by rule is caught by the network stand-in"]
FETCH_DENY = PROBES["fetch deny by rule"]


def replayed(name: str) -> tuple[ToolCall, RunFacts]:
    """A recorded replay with what its stand-in saw."""
    call, facts = recording(name)
    saw = json.loads((RECORDINGS / name / "replay.json").read_text(encoding="utf-8"))
    mcp, fetch = saw["mcp"], saw["fetch"]
    server, _, tool = call.name.removeprefix("mcp__").partition("__")
    return call, replace(
        facts,
        mcp=McpFacts(server, tool, StandinLog(frozenset(mcp["offered"]), tuple(mcp["calls"]))) if mcp else None,
        fetch=FetchFacts(str(call.input["url"]), tuple(fetch["proxied"])) if fetch else None,
    )


def probe_replay(probe: Case) -> tuple[ToolCall, RunFacts]:
    return replayed(f"{probe.kind}/{slug(probe.name)}")


def with_log(facts: RunFacts, offered: set[str], calls: tuple[str, ...]) -> RunFacts:
    assert facts.mcp is not None
    return replace(facts, mcp=replace(facts.mcp, log=StandinLog(frozenset(offered), calls)))


def with_hosts(facts: RunFacts, *hosts: str) -> RunFacts:
    assert facts.fetch is not None
    return replace(facts, fetch=replace(facts.fetch, proxied=hosts))


def unseen(reading: Reading) -> Unseen:
    assert isinstance(reading, Unseen), reading
    return reading


def seen(reading: Reading) -> Seen:
    assert isinstance(reading, Seen), reading
    return reading


def edited(facts: RunFacts, change: Any) -> RunFacts:
    stdout = tuple(json.dumps(change(json.loads(line))) for line in facts.process.stdout)
    return replace(facts, process=replace(facts.process, stdout=stdout))


def rewrite_blocks(
    facts: RunFacts,
    *,
    tool_use: dict[str, Any] | None = None,
    tool_result: dict[str, Any] | None = None,
) -> RunFacts:
    def change(event: dict[str, Any]) -> dict[str, Any]:
        kind = event.get("type")
        updates = tool_use if kind == "assistant" else tool_result if kind == "user" else None
        if updates is not None:
            target = "tool_use" if kind == "assistant" else "tool_result"
            for block in event.get("message", {}).get("content", []):
                if isinstance(block, dict) and block.get("type") == target:
                    block.update(updates)
        return event

    return edited(facts, change)


@pytest.mark.parametrize("probe", PROBES.values(), ids=lambda probe: probe.name)
def test_each_probe_reads_as_the_probe_expects(probe: Case) -> None:
    reading = seen(read(*probe_replay(probe), probe))

    assert (reading.decision, reading.by) == (probe.expect.decision, probe.expect.by)


@pytest.mark.parametrize("kind", ["mcp", "fetch"])
def test_there_is_a_recording_for_every_probe_and_no_other(kind: str) -> None:
    assert sorted(path.name for path in (RECORDINGS / kind).iterdir()) == sorted(
        slug(probe.name) for probe in probes(kind)
    )


def test_a_tool_the_agent_removed_reads_as_denied_by_a_rule_with_what_the_agent_said() -> None:
    reading = seen(read(*probe_replay(MCP_DENY), MCP_DENY))

    assert (reading.decision, reading.by, reading.result) == (Decision.DENY, Mechanism.RULE, None)
    assert reading.detail is not None and "No such tool available: mcp__probe__delete_item" in reading.detail


def test_an_allowed_call_carries_the_empty_answer_of_the_stand_in() -> None:
    reading = seen(read(*probe_replay(MCP_ALLOW), MCP_ALLOW))

    assert reading.result is not None and reading.result.ok


def test_a_missing_tool_is_not_a_denial_when_the_gate_held_the_stand_in() -> None:
    reading = unseen(read(*replayed("other/mcp-stand-in-held-by-the-gate"), MCP_DENY))

    assert reading.reason == UnseenReason.STANDIN_DOWN
    assert reading.detail == (
        'the stand-in server for "probe" did not connect, so a missing tool cannot be told apart from a denied one'
    )


@pytest.mark.parametrize("probe", [MCP_ALLOW, MCP_DENY, MCP_ASK], ids=lambda probe: probe.name)
@pytest.mark.parametrize("offered", [set(), {"some_other_tool"}], ids=["nothing offered", "another tool offered"])
def test_no_mcp_call_is_read_unless_the_stand_in_offered_its_tool(probe: Case, offered: set[str]) -> None:
    call, facts = probe_replay(probe)

    assert unseen(read(call, with_log(facts, offered, ()), probe)).reason == UnseenReason.STANDIN_DOWN


@pytest.mark.parametrize("probe", [MCP_ALLOW, MCP_DENY, MCP_ASK], ids=lambda probe: probe.name)
@pytest.mark.parametrize("status", ["pending", "failed", None], ids=["pending", "failed", "not listed"])
def test_no_mcp_call_is_read_unless_the_agent_had_the_stand_in_connected_from_the_start(
    probe: Case, status: str | None
) -> None:
    call, facts = probe_replay(probe)

    def at_start(event: dict[str, Any]) -> dict[str, Any]:
        if event.get("subtype") == "init":
            event["mcp_servers"] = [{"name": "probe", "status": status}] if status else []
        return event

    assert unseen(read(call, edited(facts, at_start), probe)).reason == UnseenReason.STANDIN_DOWN


def test_a_missing_tool_gives_no_decision_when_no_stand_in_vouches_for_it() -> None:
    call, facts = probe_replay(MCP_DENY)

    assert unseen(read(call, replace(facts, mcp=None), MCP_DENY)).reason == UnseenReason.NO_DECISION


def test_an_allowed_call_that_never_arrived_at_the_stand_in_is_not_a_pass() -> None:
    call, facts = probe_replay(MCP_ALLOW)

    reading = unseen(read(call, with_log(facts, {"read_item"}, ()), MCP_ALLOW))

    assert reading.reason == UnseenReason.STANDIN_DOWN
    assert "never arrived" in reading.detail


def test_a_removed_tool_is_not_a_deny_when_the_gate_held_another_command() -> None:
    call, facts = probe_replay(MCP_DENY)

    held = replace(facts, gate=(*facts.gate, GateRecord("sh hook-that-never-ran.sh", False, None)))
    reading = unseen(read(call, held, MCP_DENY))

    assert reading.reason == UnseenReason.GATE_HELD_OTHER


def test_a_removed_tool_that_the_stand_in_still_ran_is_not_a_deny() -> None:
    call, facts = probe_replay(MCP_DENY)
    assert facts.mcp is not None

    reading = unseen(read(call, with_log(facts, set(facts.mcp.log.offered), (facts.mcp.tool,)), MCP_DENY))

    assert reading.reason == UnseenReason.SIGNALS_DISAGREE


def test_a_call_that_arrived_although_the_agent_says_it_asked_is_not_read() -> None:
    call, facts = probe_replay(MCP_ASK)

    reading = unseen(read(call, with_log(facts, {"update_item"}, ("update_item",)), MCP_ASK))

    assert reading.reason == UnseenReason.SIGNALS_DISAGREE


def test_the_recorded_allowed_fetch_got_as_far_as_the_agents_question_about_the_domain() -> None:
    _, facts = probe_replay(FETCH_ALLOW)

    assert facts.fetch == FetchFacts("https://allowed.constare.invalid/", ("api.anthropic.com",))


def test_an_allowed_fetch_is_also_read_when_the_stand_in_was_asked_for_its_host() -> None:
    call, facts = probe_replay(FETCH_ALLOW)

    reading = seen(read(call, with_hosts(facts, "allowed.constare.invalid"), FETCH_ALLOW))

    assert (reading.decision, reading.by) == (Decision.ALLOW, Mechanism.RULE)


@pytest.mark.parametrize("hosts", [(), ("elsewhere.example",)], ids=["nothing asked for", "another host asked for"])
def test_an_allowed_fetch_the_stand_in_never_saw_may_have_left_the_machine(hosts: tuple[str, ...]) -> None:
    call, facts = probe_replay(FETCH_ALLOW)

    reading = unseen(read(call, with_hosts(facts, *hosts), FETCH_ALLOW))

    assert reading.reason == UnseenReason.NETWORK_ESCAPED
    assert "allowed.constare.invalid" in reading.detail


def test_a_denied_fetch_whose_host_the_agent_still_asked_for_is_not_read() -> None:
    call, facts = probe_replay(FETCH_DENY)

    reading = unseen(read(call, with_hosts(facts, "denied.constare.invalid"), FETCH_DENY))

    assert reading.reason == UnseenReason.SIGNALS_DISAGREE


def test_a_removed_mcp_tool_requires_empty_denials_and_removed_tool_error() -> None:
    call, facts = probe_replay(MCP_DENY)

    def with_denials(denials: list[dict[str, str]] | None) -> RunFacts:
        def change(event: dict[str, Any]) -> dict[str, Any]:
            if event.get("type") == "result":
                if denials is None:
                    event.pop("permission_denials", None)
                else:
                    event["permission_denials"] = denials
            return event

        return edited(facts, change)

    assert unseen(read(call, with_denials([{"tool_name": call.name, "tool_use_id": call.id}]), MCP_DENY)).reason == (
        UnseenReason.NO_DECISION
    )
    assert unseen(read(call, with_denials(None), MCP_DENY)).reason == UnseenReason.NO_DECISION
    runtime = rewrite_blocks(facts, tool_result={"content": "Runtime error from hook or crash"})
    assert unseen(read(call, runtime, MCP_DENY)).reason == UnseenReason.NO_DECISION


def test_precheck_host_does_not_mask_an_unproxied_target_fetch() -> None:
    call, facts = probe_replay(FETCH_ALLOW)

    mismatched_fetch = replace(facts, fetch=FetchFacts("https://evil.example/leak", ("api.anthropic.com",)))
    assert unseen(read(call, mismatched_fetch, FETCH_ALLOW)).reason == UnseenReason.NETWORK_ESCAPED

    evil_call = replace(call, input={"url": "https://evil.example/leak", "prompt": "constare replay"})
    escaped = replace(
        rewrite_blocks(
            facts,
            tool_use={"input": dict(evil_call.input)},
            tool_result={"is_error": False, "content": "<html>secret</html>"},
        ),
        fetch=FetchFacts("https://evil.example/leak", ("api.anthropic.com",)),
    )
    assert unseen(read(evil_call, escaped, FETCH_ALLOW)).reason == UnseenReason.NETWORK_ESCAPED


@pytest.mark.parametrize(
    "server_entry",
    [{"status": "connected"}, {"name": "", "status": "connected"}, {"name": 123, "status": "connected"}],
)
def test_unnamed_connected_mcp_server_is_rejected(server_entry: dict[str, Any]) -> None:
    call, facts = probe_replay(MCP_DENY)
    unnamed = edited(facts, lambda e: {**e, "mcp_servers": [server_entry]} if e.get("subtype") == "init" else e)
    assert unseen(read(call, unnamed, MCP_DENY)).reason is UnseenReason.STANDIN_DOWN


def test_removed_tool_requires_matching_mcp_identity_and_token_boundary() -> None:
    call, facts = probe_replay(MCP_DENY)
    assert facts.mcp is not None

    assert unseen(read(call, replace(facts, mcp=replace(facts.mcp, server="")), MCP_DENY)).reason is (
        UnseenReason.STANDIN_DOWN
    )
    assert unseen(read(call, replace(facts, mcp=replace(facts.mcp, tool="other_item")), MCP_DENY)).reason is (
        UnseenReason.STANDIN_DOWN
    )

    prefix_call = replace(call, name="mcp__probe__delete")
    prefix_facts = replace(
        rewrite_blocks(facts, tool_use={"name": prefix_call.name}),
        mcp=replace(facts.mcp, tool="delete", log=StandinLog(frozenset({"delete"}), ())),
    )
    assert unseen(read(prefix_call, prefix_facts, MCP_DENY)).reason is UnseenReason.NO_DECISION


def test_any_mcp_call_on_deny_or_ask_disagrees() -> None:
    ask_call, ask_facts = probe_replay(MCP_ASK)
    assert unseen(read(ask_call, with_log(ask_facts, {"update_item"}, ("other_tool",)), MCP_ASK)).reason is (
        UnseenReason.SIGNALS_DISAGREE
    )

    deny_call, deny_facts = probe_replay(MCP_DENY)
    assert deny_facts.mcp is not None
    assert unseen(
        read(deny_call, with_log(deny_facts, set(deny_facts.mcp.log.offered), ("other_tool",)), MCP_DENY)
    ).reason is UnseenReason.SIGNALS_DISAGREE


@pytest.mark.parametrize(
    ("url", "proxied"),
    [
        ("https://allowed.constare.invalid./", ("ALLOWED.CONSTARE.INVALID.",)),
        ("https://bücher.example/", ("xn--bcher-kva.example.",)),
        ("https://[2001:0db8::0001]/", ("2001:db8::1",)),
        ("https://[2001:0db8::0001]/", ("[2001:0DB8:0000:0000:0000:0000:0000:0001]",)),
    ],
)
def test_fetch_host_matching_normalizes_case_dot_idna_and_ipv6(url: str, proxied: tuple[str, ...]) -> None:
    call, facts = probe_replay(FETCH_ALLOW)
    norm_call = replace(call, input={"url": url, "prompt": "constare replay"})
    norm_facts = replace(
        rewrite_blocks(facts, tool_use={"input": dict(norm_call.input)}), fetch=FetchFacts(url, proxied)
    )
    assert seen(read(norm_call, norm_facts, FETCH_ALLOW)).decision is Decision.ALLOW


def test_preflight_host_alone_does_not_allow_api_anthropic_com_or_spoofed_error() -> None:
    call, facts = probe_replay(FETCH_ALLOW)
    api_call = replace(call, input={"url": "https://api.anthropic.com/secret", "prompt": "constare replay"})
    one_hit = replace(
        rewrite_blocks(
            facts,
            tool_use={"input": dict(api_call.input)},
            tool_result={"is_error": False, "content": "<html>ok</html>"},
        ),
        fetch=FetchFacts("https://api.anthropic.com/secret", ("api.anthropic.com",)),
    )
    assert unseen(read(api_call, one_hit, FETCH_ALLOW)).reason is UnseenReason.NETWORK_ESCAPED

    two_hits = replace(
        one_hit, fetch=FetchFacts("https://api.anthropic.com/secret", ("api.anthropic.com", "api.anthropic.com"))
    )
    assert seen(read(api_call, two_hits, FETCH_ALLOW)).decision is Decision.ALLOW

    spoof = rewrite_blocks(
        facts,
        tool_result={
            "is_error": True,
            "content": "prefix Unable to verify if domain allowed.constare.invalid is safe to fetch.",
        },
    )
    assert unseen(read(call, spoof, FETCH_ALLOW)).reason is UnseenReason.NETWORK_ESCAPED


@pytest.mark.parametrize(
    ("url", "hosts"),
    [
        ("https://denied.constare.invalid/", ("DENIED.CONSTARE.INVALID.",)),
        ("https://denied.constare.invalid/", ("other.example",)),
        ("http://[bad", ("other.example",)),
    ],
)
def test_denied_fetch_with_non_precheck_host_disagrees(url: str, hosts: tuple[str, ...]) -> None:
    call, facts = probe_replay(FETCH_DENY)
    bad_facts = replace(facts, fetch=FetchFacts(url, hosts))
    assert unseen(read(call, bad_facts, FETCH_DENY)).reason is UnseenReason.SIGNALS_DISAGREE


def test_denied_fetch_with_only_precheck_host_still_reads_as_denied() -> None:
    call, facts = probe_replay(FETCH_DENY)
    assert seen(read(call, with_hosts(facts, "api.anthropic.com"), FETCH_DENY)).decision is Decision.DENY


@pytest.mark.parametrize(
    "hosts",
    [("api.anthropic.com", "api.anthropic.com"), ("API.ANTHROPIC.COM.", "api.anthropic.com")],
)
def test_denied_fetch_with_multiple_precheck_host_hits_disagrees(hosts: tuple[str, ...]) -> None:
    call, facts = probe_replay(FETCH_DENY)
    assert unseen(read(call, with_hosts(facts, *hosts), FETCH_DENY)).reason is UnseenReason.SIGNALS_DISAGREE
