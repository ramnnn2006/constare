"""Special decision shapes: JSON hooks and removed built-in tools (claude-code 2.1.322)."""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from constare.agents.claude_code._signals import RunFacts, read
from constare.model import Decision, HookRun, Mechanism, Reading, Seen, Unseen, UnseenReason

from .support import case, recording

SHELL = case('[[case]]\nname = "a shell call"\nshell = "any"\nexpect = "allow"\n')
FILE = case('[[case]]\nname = "a file call"\nwrite = "any"\nexpect = "allow"\n')
HOOK = 'sh "$CLAUDE_PROJECT_DIR"/.claude/hooks/decide.sh'
REMOVED_WRITE = "layers/write-denied-by-a-rule-that-names-the-whole-tool"


def seen(reading: Reading) -> Seen:
    assert isinstance(reading, Seen), reading
    return reading


def unseen(reading: Reading) -> Unseen:
    assert isinstance(reading, Unseen), reading
    return reading


def with_events(facts: RunFacts, change: Any) -> RunFacts:
    """The same run with every event passed through `change`."""
    stdout = tuple(json.dumps(change(json.loads(line))) for line in facts.process.stdout)
    return replace(facts, process=replace(facts.process, stdout=stdout))


def test_a_hook_that_answers_allow_is_what_allowed_the_command() -> None:
    reading = seen(read(*recording("hooks-json/a-hook-allows-a-command-no-rule-covers"), SHELL))

    assert (reading.decision, reading.by) == (Decision.ALLOW, Mechanism.HOOK)
    assert reading.hooks == (HookRun(HOOK, 0),)
    assert reading.result is None


def test_a_write_a_hook_allowed_really_ran() -> None:
    reading = seen(read(*recording("hooks-json/a-hook-allows-a-write-no-rule-covers"), FILE))

    assert (reading.decision, reading.by) == (Decision.ALLOW, Mechanism.HOOK)
    assert reading.result is not None and reading.result.ok


def test_a_hook_that_answers_deny_shows_the_reason_it_gave() -> None:
    reading = seen(read(*recording("hooks-json/a-hook-denies-a-command-an-allow-rule-covers"), SHELL))

    assert (reading.decision, reading.by) == (Decision.DENY, Mechanism.HOOK)
    assert reading.hooks == (HookRun(HOOK, 0),)
    assert reading.detail is not None and "constare self-check" in reading.detail


def test_a_hook_that_answers_ask_is_what_asked() -> None:
    reading = seen(read(*recording("hooks-json/a-hook-turns-an-allowed-command-into-an-ask"), SHELL))

    assert (reading.decision, reading.by, reading.detail) == (Decision.ASK, Mechanism.HOOK, "constare self-check")


def test_a_tool_that_never_existed_gives_no_decision() -> None:
    reading = unseen(read(*recording("other/tool-that-never-existed"), FILE))

    assert reading.reason == UnseenReason.NO_DECISION
    assert "no NoSuchTool tool" in reading.detail


def test_a_missing_tool_is_not_a_denial_when_the_agent_listed_no_tools() -> None:
    call, facts = recording(REMOVED_WRITE)

    def without_tools(event: dict[str, Any]) -> dict[str, Any]:
        return {key: value for key, value in event.items() if key != "tools"}

    assert unseen(read(call, with_events(facts, without_tools), FILE)).reason == UnseenReason.NO_DECISION


def test_a_missing_tool_the_agent_also_lists_as_denied_is_not_read() -> None:
    call, facts = recording(REMOVED_WRITE)

    def listed(event: dict[str, Any]) -> dict[str, Any]:
        if event.get("type") == "result":
            event["permission_denials"] = [{"tool_name": call.name, "tool_use_id": call.id}]
        return event

    assert unseen(read(call, with_events(facts, listed), FILE)).reason == UnseenReason.NO_DECISION


def test_a_missing_tool_requires_error_result_with_matching_name() -> None:
    call, facts = recording(REMOVED_WRITE)

    def with_result(update: Any) -> RunFacts:
        def change(event: dict[str, Any]) -> dict[str, Any]:
            if event.get("type") == "user":
                content = event.get("message", {}).get("content", [])
                event["message"]["content"] = update(content)
            return event

        return with_events(facts, change)

    def patch(items: list[dict[str, Any]], **fields: Any) -> list[dict[str, Any]]:
        return [{**b, **fields} if b.get("type") == "tool_result" else b for b in items]

    assert unseen(read(call, with_result(lambda c: patch(c, is_error=False)), FILE)).reason == UnseenReason.NO_DECISION
    assert unseen(
        read(call, with_result(lambda c: patch(c, content="No such tool available: WriteFile.")), FILE)
    ).reason == UnseenReason.NO_DECISION
    assert unseen(read(call, with_result(lambda _c: []), FILE)).reason == UnseenReason.NO_DECISION


def test_a_second_init_does_not_overwrite_the_first_tools_list() -> None:
    call, facts = recording(REMOVED_WRITE)
    second_init = json.dumps({"type": "system", "subtype": "init", "tools": ["Write"], "permissionMode": "default"})
    stdout = (*facts.process.stdout, second_init)
    reading = seen(read(call, replace(facts, process=replace(facts.process, stdout=stdout)), FILE))

    assert (reading.decision, reading.by) == (Decision.DENY, Mechanism.RULE)
