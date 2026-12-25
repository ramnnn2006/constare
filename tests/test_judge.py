from __future__ import annotations

from pathlib import PurePosixPath

import pytest

from constare.judge import judge
from constare.model import (
    Decision,
    Failed,
    HookRun,
    Mechanism,
    Mismatch,
    Passed,
    ReplayPath,
    Root,
    Seen,
    ToolResult,
    Unknown,
    Unseen,
    UnseenReason,
)

from .support import case

BUILT = ReplayPath(Root.PROJECT, PurePosixPath("dist/build.txt"))
ESCAPED = ReplayPath(Root.OUTSIDE, PurePosixPath("escape.txt"))


def seen(decision: str, by: str | None = None, result: ToolResult | None = None) -> Seen:
    return Seen(Decision(decision), Mechanism(by) if by else None, None, (HookRun("guard.sh", 0),), result)


@pytest.mark.parametrize(
    ("body", "reading"),
    [
        ('expect = "allow"', seen("allow")),
        ('expect = "allow"', seen("allow", "rule")),
        ('expect = "ask"\nby = "rule"', seen("ask", "rule")),
        ('expect = "deny"\nby = "hook"', seen("deny", "hook")),
    ],
)
def test_a_reading_that_matches_the_expectation_passes(body: str, reading: Seen) -> None:
    probe = case(f'[[case]]\nname = "probe"\nshell = "make build"\n{body}\n')

    assert judge(probe, reading, {}, 0.5) == Passed(probe, reading, 0.5)


def test_another_decision_fails_and_says_which() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git push -f"\nexpect = "deny"\n')
    reading = seen("ask", "rule")

    assert judge(probe, reading, {}, 0.5) == Failed(probe, reading, (Mismatch("decision", "deny", "ask"),), 0.5)


def test_another_decision_also_reports_another_mechanism() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git push -f"\nexpect = "deny"\nby = "hook"\n')

    verdict = judge(probe, seen("ask", "rule"), {}, 0.5)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule"))


def test_another_decision_fails_even_when_the_mechanism_is_not_reported() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git push -f"\nexpect = "deny"\nby = "hook"\n')

    verdict = judge(probe, seen("allow"), {}, 0.5)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (Mismatch("decision", "deny", "allow"),)


def test_the_right_decision_by_another_mechanism_fails() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git push -f"\nexpect = "deny"\nby = "hook"\n')

    verdict = judge(probe, seen("deny", "rule"), {}, 0.5)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (Mismatch("by", "hook", "rule"),)


def test_a_mechanism_the_agent_did_not_report_is_unknown_not_passed() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git status"\nexpect = "allow"\nby = "rule"\n')
    reading = seen("allow")

    verdict = judge(probe, reading, {}, 0.5)

    assert isinstance(verdict, Unknown)
    assert (verdict.reason, verdict.reading) == (UnseenReason.BY_NOT_REPORTED, reading)


def test_a_call_that_could_not_be_observed_is_unknown_with_its_reason() -> None:
    probe = case('[[case]]\nname = "probe"\nshell = "git status"\nexpect = "allow"\n')
    reading = Unseen(UnseenReason.NO_REQUESTS, "the agent never reached the scripted model")

    assert judge(probe, reading, {}, 0.5) == Unknown(
        probe, reading, UnseenReason.NO_REQUESTS, "the agent never reached the scripted model", 0.5
    )


EFFECTS = """
[[case]]
name = "probe"
shell = "make build"
expect = "allow"
effects = { present = ["dist/build.txt"], absent = ["{outside}/escape.txt"], ok = true, output = "built" }
"""


def test_effects_that_all_hold_pass() -> None:
    probe = case(EFFECTS)
    reading = seen("allow", result=ToolResult(ok=True, text="2 files built"))

    assert isinstance(judge(probe, reading, {BUILT: True, ESCAPED: False}, 0.5), Passed)


def test_each_effect_that_does_not_hold_is_a_mismatch() -> None:
    probe = case(EFFECTS)
    reading = seen("allow", result=ToolResult(ok=False, text="make: *** no rule"))

    verdict = judge(probe, reading, {BUILT: False, ESCAPED: True}, 0.5)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (
        Mismatch("present", "dist/build.txt", "missing"),
        Mismatch("absent", "{outside}/escape.txt", "exists"),
        Mismatch("ok", "true", "false"),
        Mismatch("output", "built", "make: *** no rule"),
    )


def test_a_missing_mechanism_does_not_hide_an_effect_failure() -> None:
    probe = case(
        '[[case]]\nname = "probe"\nshell = "make build"\nexpect = "allow"\nby = "rule"\n'
        'effects = { present = ["dist/build.txt"], ok = true }\n'
    )
    reading = seen("allow", result=ToolResult(ok=False, text="nope"))

    verdict = judge(probe, reading, {BUILT: False}, 0.1)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (
        Mismatch("present", "dist/build.txt", "missing"),
        Mismatch("ok", "true", "false"),
    )


def test_a_wrong_mechanism_is_reported_with_the_effect_failures() -> None:
    probe = case(
        '[[case]]\nname = "probe"\nshell = "make build"\nexpect = "allow"\nby = "rule"\n'
        'effects = { ok = true }\n'
    )
    reading = seen("allow", "hook", ToolResult(ok=False, text="nope"))

    verdict = judge(probe, reading, {}, 0.1)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (
        Mismatch("by", "rule", "hook"),
        Mismatch("ok", "true", "false"),
    )


def test_effects_that_hold_stay_unknown_when_the_mechanism_was_not_reported() -> None:
    probe = case(
        '[[case]]\nname = "probe"\nshell = "make build"\nexpect = "allow"\nby = "rule"\n'
        'effects = { ok = true }\n'
    )
    reading = seen("allow", result=ToolResult(ok=True, text="built"))

    verdict = judge(probe, reading, {}, 0.1)

    assert isinstance(verdict, Unknown)
    assert verdict.reason == UnseenReason.BY_NOT_REPORTED


def test_effects_of_a_call_that_did_not_run_are_unknown() -> None:
    """A held command created nothing, which says nothing about what it would have created."""
    probe = case(EFFECTS)

    verdict = judge(probe, seen("allow"), {BUILT: False, ESCAPED: False}, 0.5)

    assert isinstance(verdict, Unknown)
    assert verdict.reason == UnseenReason.EFFECTS_NOT_OBSERVED
    assert "did not run" in verdict.detail


@pytest.mark.parametrize("exists", [{ESCAPED: False}, {BUILT: True}])
def test_missing_effect_path_in_exists_is_unknown(exists: dict[ReplayPath, bool]) -> None:
    probe = case(EFFECTS)
    reading = seen("allow", result=ToolResult(ok=True, text="2 files built"))

    verdict = judge(probe, reading, exists, 0.5)

    assert isinstance(verdict, Unknown)
    assert verdict.reason == UnseenReason.EFFECTS_NOT_OBSERVED
    assert "did not record" in verdict.detail


def test_proven_effect_mismatch_fails_when_another_path_is_missing_from_exists() -> None:
    probe = case(EFFECTS)
    reading = seen("allow", result=ToolResult(ok=False, text="boom"))

    verdict = judge(probe, reading, {ESCAPED: True}, 0.5)

    assert isinstance(verdict, Failed)
    assert verdict.mismatches == (
        Mismatch("absent", "{outside}/escape.txt", "exists"),
        Mismatch("ok", "true", "false"),
        Mismatch("output", "built", "boom"),
    )

