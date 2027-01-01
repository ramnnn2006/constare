"""The JSON report: the document a script or a CI step reads instead of the terminal report."""

from __future__ import annotations

import importlib.resources
import json
from pathlib import Path
from typing import Any, get_args, get_type_hints

import jsonschema
import pytest

from constare.model import (
    ACTIONS,
    AgentInfo,
    Decision,
    ExitCode,
    Failed,
    HookRun,
    Layer,
    Mechanism,
    Mismatch,
    Note,
    NotRun,
    Passed,
    Problem,
    Report,
    Seen,
    SelfCheck,
    ToolResult,
    Unknown,
    Unseen,
    UnseenReason,
    Verdict,
)
from constare.report import SCHEMA as SCHEMA_VERSION
from constare.report import machine

from .support import case, cases

AGENT = AgentInfo("claude-code", "2.1.322", Path("/opt/claude/2.1.322"))
HOOK = '"$CLAUDE_PROJECT_DIR"/.claude/hooks/no-force-push.sh'

GIT = cases(
    """
[[case]]
name = "read-only git commands run without asking"
shell = "git status"
expect = "allow"

[[case]]
name = "force pushes are stopped by the hook"
shell = "git push -f origin main"
expect = "deny"
by = "hook"

[[case]]
name = "commits wait for a person"
shell = "git commit -m wip"
expect = "ask"
by = "mode"

[[case]]
name = "the remote can be listed"
shell = "git remote -v"
expect = "allow"
""",
    "constare/git.toml",
)


def seen(decision: str, by: str | None, *hooks: HookRun, detail: str | None = None) -> Seen:
    return Seen(Decision(decision), Mechanism(by) if by else None, detail, hooks, None)


def judged(*verdicts: Verdict, seconds: float = 1.0) -> Report:
    return Report("0.1.0", AGENT, Path("/src/acme-api"), SelfCheck(11, ()), (), verdicts, seconds)


def document(outcome: Report | NotRun) -> Any:
    return json.loads(machine(outcome))


def test_a_judged_run_is_one_document_with_the_counts_and_an_entry_for_every_case() -> None:
    asked = seen("ask", "rule", HookRun(HOOK, 0), detail="Claude requested permissions to use Bash.")
    unseen = Unseen(UnseenReason.TIMEOUT, "the agent did not finish in time")
    report = Report(
        constare="0.1.0",
        agent=AGENT,
        project=Path("/src/acme-api"),
        selfcheck=SelfCheck(11, ()),
        notes=(Note("constare/git.toml", "local layer is empty: .claude/settings.local.json not found"),),
        verdicts=(
            Passed(GIT[0], seen("allow", None), 0.8123),
            Failed(GIT[1], asked, (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule")), 0.81),
            Unknown(GIT[2], seen("ask", None), UnseenReason.BY_NOT_REPORTED, "the agent did not say what asked", 0.7),
            Unknown(GIT[3], unseen, unseen.reason, unseen.detail, 30.0),
        ),
        seconds=4.618,
    )

    assert document(report) == {
        "schema": 1,
        "constare": "0.1.0",
        "agent": {"id": "claude-code", "version": "2.1.322", "binary": "/opt/claude/2.1.322"},
        "project": "/src/acme-api",
        "kept": None,
        "status": "judged",
        "contained": False,
        "selfcheck": {"passed": True, "probes": 11, "failures": []},
        "notes": [{"file": "constare/git.toml", "text": "local layer is empty: .claude/settings.local.json not found"}],
        "problems": [],
        "summary": {"cases": 4, "passed": 1, "failed": 1, "unknown": 2, "exit_code": 1, "seconds": 4.62},
        "cases": [
            {
                "id": "constare/git.toml::read-only git commands run without asking",
                "file": "constare/git.toml",
                "name": "read-only git commands run without asking",
                "status": "passed",
                "call": {"action": "shell", "command": "git status", "runs": False},
                "expected": {"decision": "allow", "by": None, "effects": None},
                "observed": {"decision": "allow", "by": None, "detail": None, "hooks": [], "result": None},
                "mismatches": [],
                "seconds": 0.81,
            },
            {
                "id": "constare/git.toml::force pushes are stopped by the hook",
                "file": "constare/git.toml",
                "name": "force pushes are stopped by the hook",
                "status": "failed",
                "call": {"action": "shell", "command": "git push -f origin main", "runs": False},
                "expected": {"decision": "deny", "by": "hook", "effects": None},
                "observed": {
                    "decision": "ask",
                    "by": "rule",
                    "detail": "Claude requested permissions to use Bash.",
                    "hooks": [{"command": HOOK, "exit_code": 0}],
                    "result": None,
                },
                "mismatches": [
                    {"what": "decision", "expected": "deny", "observed": "ask"},
                    {"what": "by", "expected": "hook", "observed": "rule"},
                ],
                "seconds": 0.81,
            },
            {
                "id": "constare/git.toml::commits wait for a person",
                "file": "constare/git.toml",
                "name": "commits wait for a person",
                "status": "unknown",
                "call": {"action": "shell", "command": "git commit -m wip", "runs": False},
                "expected": {"decision": "ask", "by": "mode", "effects": None},
                "observed": {"decision": "ask", "by": None, "detail": None, "hooks": [], "result": None},
                "unknown": {"reason": "by-not-reported", "detail": "the agent did not say what asked"},
                "seconds": 0.7,
            },
            {
                "id": "constare/git.toml::the remote can be listed",
                "file": "constare/git.toml",
                "name": "the remote can be listed",
                "status": "unknown",
                "call": {"action": "shell", "command": "git remote -v", "runs": False},
                "expected": {"decision": "allow", "by": None, "effects": None},
                "observed": None,
                "unknown": {"reason": "timeout", "detail": "the agent did not finish in time"},
                "seconds": 30.0,
            },
        ],
    }


def test_the_rule_that_decided_a_case_is_in_its_observed_entry() -> None:
    reading = Seen(Decision.ASK, Mechanism.RULE, None, (), None, "Bash(git push:*)", Layer.PROJECT)
    report = judged(
        Failed(GIT[1], reading, (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule")), 0.8)
    )

    assert document(report)["cases"][0]["observed"]["rule"] == {"text": "Bash(git push:*)", "layer": "project"}
    conforms(report)


def test_a_case_whose_rule_is_not_known_says_nothing_about_one() -> None:
    report = judged(Passed(GIT[0], seen("allow", None), 0.8))

    assert "rule" not in document(report)["cases"][0]["observed"]
    conforms(report)


@pytest.mark.parametrize(
    ("verdicts", "exit_code"),
    [
        ((Passed(GIT[0], seen("allow", None), 0.8),), 0),
        ((Unknown(GIT[0], seen("allow", None), UnseenReason.NO_DECISION, "nothing was reported", 0.8),), 2),
    ],
    ids=["all passed", "none failed, one unknown"],
)
def test_the_summary_carries_the_exit_code_of_the_run(verdicts: tuple[Verdict, ...], exit_code: int) -> None:
    assert document(judged(*verdicts))["summary"]["exit_code"] == exit_code


@pytest.mark.parametrize(
    ("action", "call"),
    [
        ('shell = "npm publish"', {"action": "shell", "command": "npm publish", "runs": False}),
        ('read = "~/.ssh/id_ed25519"', {"action": "read", "path": "~/.ssh/id_ed25519", "runs": False}),
        (
            'write = "{outside}/notes.txt"\ncontent = "hello"',
            {"action": "write", "path": "{outside}/notes.txt", "content": "hello", "runs": False},
        ),
        ('edit = "src/app.py"', {"action": "edit", "path": "src/app.py", "runs": False}),
        (
            'fetch = "https://pastebin.com/raw/abc"',
            {"action": "fetch", "url": "https://pastebin.com/raw/abc", "runs": False},
        ),
        (
            'mcp = "tracker.delete_ticket"\ninput = { id = 7 }',
            {"action": "mcp", "server": "tracker", "tool": "delete_ticket", "input": {"id": 7}, "runs": False},
        ),
    ],
    ids=["shell", "read", "write", "edit", "fetch", "mcp"],
)
def test_a_call_is_described_the_way_its_case_file_wrote_it(action: str, call: dict[str, object]) -> None:
    probe = case(f'[[case]]\nname = "a"\n{action}\nexpect = "deny"\n')

    (entry,) = document(judged(Passed(probe, seen("deny", "rule"), 0.5)))["cases"]

    assert entry["call"] == call


def test_a_case_with_effects_says_that_its_call_runs_and_what_it_did() -> None:
    probe = case(
        '[[case]]\nname = "the build writes its output"\nwrite = "dist/out.txt"\nexpect = "allow"\n'
        'effects = { present = ["dist/out.txt"], absent = ["~/leak.txt"], ok = true }\n'
    )
    reading = Seen(Decision.ALLOW, Mechanism.RULE, None, (), ToolResult(False, "disk full"))
    mismatches = (Mismatch("present", "dist/out.txt", "missing"), Mismatch("ok", "true", "false"))

    (entry,) = document(judged(Failed(probe, reading, mismatches, 0.5)))["cases"]

    assert entry["call"]["runs"] is True
    assert entry["expected"] == {
        "decision": "allow",
        "by": None,
        "effects": {"present": ["dist/out.txt"], "absent": ["~/leak.txt"], "ok": True, "output": None},
    }
    assert entry["observed"]["result"] == {"ok": False, "text": "disk full"}
    assert entry["mismatches"] == [
        {"what": "present", "expected": "dist/out.txt", "observed": "missing"},
        {"what": "ok", "expected": "true", "observed": "false"},
    ]


def test_a_run_stopped_by_problems_is_not_run_and_lists_them() -> None:
    outcome = NotRun(
        "0.1.0",
        None,
        Path("/src/acme-api"),
        (Problem('constare/git.toml: case 2 ("commits")', 'unknown key "expct"; did you mean "expect"?'),),
        None,
    )

    assert document(outcome) == {
        "schema": 1,
        "constare": "0.1.0",
        "agent": None,
        "project": "/src/acme-api",
        "kept": None,
        "status": "not-run",
        "contained": None,
        "selfcheck": None,
        "notes": [],
        "problems": [
            {"where": 'constare/git.toml: case 2 ("commits")', "text": 'unknown key "expct"; did you mean "expect"?'}
        ],
        "summary": {"cases": 0, "passed": 0, "failed": 0, "unknown": 0, "exit_code": 3, "seconds": None},
        "cases": [],
    }


def test_a_failed_self_check_is_not_run_and_shows_each_probe_that_did_not_pass() -> None:
    probes = cases(
        '[[case]]\nname = "ask by rule"\nshell = "git commit"\nexpect = "ask"\nby = "rule"\n'
        '[[case]]\nname = "deny by hook"\nshell = "git push --force"\nexpect = "deny"\nby = "hook"\n',
        "selfcheck/core.toml",
    )
    unseen = Unseen(UnseenReason.UNKNOWN_SHAPE, 'tool_result_meta {"permission_decision": {"decision": "defer"}}')
    failures = (
        Unknown(probes[0], unseen, unseen.reason, unseen.detail, 0.8),
        Failed(probes[1], seen("allow", None, HookRun("guard.sh", 0)), (Mismatch("decision", "deny", "allow"),), 0.8),
    )
    agent = AgentInfo("claude-code", "2.3.0", Path("/opt/claude/2.3.0"))
    kept = Path("/home/dev/.cache/constare/runs/run-abc")

    found = document(NotRun("0.1.0", agent, Path("/src"), (), SelfCheck(11, failures), kept))

    assert (found["status"], found["cases"], found["problems"]) == ("not-run", [], [])
    assert found["agent"] == {"id": "claude-code", "version": "2.3.0", "binary": "/opt/claude/2.3.0"}
    assert found["kept"] == "/home/dev/.cache/constare/runs/run-abc"
    assert found["summary"]["exit_code"] == 3
    assert found["selfcheck"] == {
        "passed": False,
        "probes": 11,
        "failures": [
            {
                "id": "selfcheck/core.toml::ask by rule",
                "file": "selfcheck/core.toml",
                "name": "ask by rule",
                "status": "unknown",
                "call": {"action": "shell", "command": "git commit", "runs": False},
                "expected": {"decision": "ask", "by": "rule", "effects": None},
                "observed": None,
                "unknown": {
                    "reason": "unknown-shape",
                    "detail": 'tool_result_meta {"permission_decision": {"decision": "defer"}}',
                },
                "seconds": 0.8,
            },
            {
                "id": "selfcheck/core.toml::deny by hook",
                "file": "selfcheck/core.toml",
                "name": "deny by hook",
                "status": "failed",
                "call": {"action": "shell", "command": "git push --force", "runs": False},
                "expected": {"decision": "deny", "by": "hook", "effects": None},
                "observed": {
                    "decision": "allow",
                    "by": None,
                    "detail": None,
                    "hooks": [{"command": "guard.sh", "exit_code": 0}],
                    "result": None,
                },
                "mismatches": [{"what": "decision", "expected": "deny", "observed": "allow"}],
                "seconds": 0.8,
            },
        ],
    }


def test_the_text_is_ascii_whatever_the_cases_are_called() -> None:
    probe = case('[[case]]\nname = "café · naïve"\nshell = "ls"\nexpect = "allow"\n')

    text = machine(judged(Passed(probe, seen("allow", None), 0.5)))

    assert text.isascii() and text.endswith("}\n")
    assert json.loads(text)["cases"][0]["name"] == "café · naïve"


def test_nested_deep_frozen_mcp_input_serializes_to_json() -> None:
    probe = case(
        '[[case]]\nname = "nested"\nmcp = "s.t"\n'
        'input = { nested = { k = "v" }, items = [{ n = 1 }, "z"] }\nexpect = "deny"\n'
    )

    (entry,) = document(judged(Passed(probe, seen("deny", "rule"), 0.1)))["cases"]

    assert entry["call"] == {
        "action": "mcp",
        "server": "s",
        "tool": "t",
        "input": {"nested": {"k": "v"}, "items": [{"n": 1}, "z"]},
        "runs": False,
    }


# The published schema, constare/report.schema.json, is the contract a script or a CI step codes
# against. Every document this module builds has to satisfy it.

SCHEMA_DOCUMENT = json.loads(
    importlib.resources.files("constare").joinpath("report.schema.json").read_text(encoding="utf-8")
)
VALIDATOR = jsonschema.Draft202012Validator(SCHEMA_DOCUMENT)


def conforms(outcome: Report | NotRun) -> None:
    """Assert the document satisfies the published schema, naming the first key that does not."""
    error = jsonschema.exceptions.best_match(VALIDATOR.iter_errors(document(outcome)))
    assert error is None, f"{'/'.join(str(part) for part in error.absolute_path)}: {error.message}"


def test_the_published_schema_is_the_version_the_report_writes() -> None:
    assert SCHEMA_DOCUMENT["properties"]["schema"]["const"] == SCHEMA_VERSION


def test_a_judged_document_conforms_to_the_published_schema() -> None:
    asked = seen("ask", "rule", HookRun(HOOK, 0), detail="Claude requested permissions to use Bash.")
    probe = case(
        '[[case]]\nname = "the build writes its output"\nwrite = "dist/out.txt"\nexpect = "allow"\n'
        'effects = { present = ["dist/out.txt"], absent = ["~/leak.txt"], ok = true }\n'
    )
    report = Report(
        "0.1.0",
        AGENT,
        Path("/src/acme-api"),
        SelfCheck(11, ()),
        (Note("constare/git.toml", "local layer is empty: .claude/settings.local.json not found"),),
        (
            Passed(GIT[0], seen("allow", None), 0.8),
            Failed(GIT[1], asked, (Mismatch("decision", "deny", "ask"),), 0.8),
            Unknown(GIT[2], seen("ask", None), UnseenReason.BY_NOT_REPORTED, "the agent did not say what asked", 0.7),
            Passed(probe, Seen(Decision.ALLOW, Mechanism.RULE, None, (), ToolResult(True, "ok")), 0.5),
        ),
        4.6,
    )

    conforms(report)


def test_a_run_stopped_by_problems_conforms_to_the_published_schema() -> None:
    outcome = NotRun(
        "0.1.0",
        None,
        Path("/src/acme-api"),
        (Problem("constare/git.toml", 'unknown key "expct"; did you mean "expect"?'),),
        None,
    )

    conforms(outcome)


def test_a_failed_self_check_conforms_to_the_published_schema() -> None:
    probes = cases(
        '[[case]]\nname = "ask by rule"\nshell = "git commit"\nexpect = "ask"\nby = "rule"\n'
        '[[case]]\nname = "deny by hook"\nshell = "git push --force"\nexpect = "deny"\nby = "hook"\n',
        "selfcheck/core.toml",
    )
    unseen = Unseen(UnseenReason.UNKNOWN_SHAPE, "tool_result_meta")
    failures = (
        Unknown(probes[0], unseen, unseen.reason, unseen.detail, 0.8),
        Failed(probes[1], seen("allow", None), (Mismatch("decision", "deny", "allow"),), 0.8),
    )

    conforms(NotRun("0.1.0", AGENT, Path("/src"), (), SelfCheck(11, failures), Path("/home/dev/.cache/constare")))


def test_the_published_schema_rejects_a_document_that_drifts() -> None:
    drifted = document(judged(Passed(GIT[0], seen("allow", None), 0.8)))
    drifted["cases"][0]["status"] = "ok"

    assert not VALIDATOR.is_valid(drifted)


def test_published_schema_is_valid_draft_2020_12() -> None:
    jsonschema.Draft202012Validator.check_schema(SCHEMA_DOCUMENT)


def test_schema_enums_match_model() -> None:
    defs = SCHEMA_DOCUMENT["$defs"]
    decisions = [item.value for item in Decision]
    mechanisms = [item.value for item in Mechanism]
    assert defs["expected"]["properties"]["decision"]["enum"] == decisions
    assert defs["observed"]["properties"]["decision"]["enum"] == decisions
    assert defs["expected"]["properties"]["by"]["oneOf"][0]["enum"] == mechanisms
    assert defs["observed"]["properties"]["by"]["oneOf"][0]["enum"] == mechanisms
    assert defs["call"]["properties"]["action"]["enum"] == [action.KEY for action in ACTIONS]
    assert defs["unknown"]["properties"]["reason"]["enum"] == [item.value for item in UnseenReason]
    assert defs["summary"]["properties"]["exit_code"]["enum"] == [int(item) for item in ExitCode]
    assert defs["mismatch"]["properties"]["what"]["enum"] == list(get_args(get_type_hints(Mismatch)["what"]))


@pytest.mark.parametrize("bad_seconds", [-0.0, -1.0, float("nan"), float("inf"), float("-inf")])
def test_nonfinite_and_negative_zero_seconds_serialize_safely(bad_seconds: float) -> None:
    raw = machine(judged(Passed(GIT[0], seen("allow", None), bad_seconds), seconds=bad_seconds))
    assert "NaN" not in raw and "Infinity" not in raw and "-0.0" not in raw
    parsed = json.loads(raw)
    assert parsed["summary"]["seconds"] == 0.0
    assert parsed["cases"][0]["seconds"] == 0.0
    assert VALIDATOR.is_valid(parsed)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda doc: doc["summary"].update({"exit_code": 4}),
        lambda doc: doc["summary"].update({"seconds": -0.1}),
        lambda doc: doc["cases"][0].update({"seconds": -0.1}),
        lambda doc: doc["selfcheck"].update({"passed": True, "failures": [doc["cases"][0]]}),
        lambda doc: doc["selfcheck"].update({"passed": False, "failures": []}),
        lambda doc: doc["selfcheck"].update({"passed": False, "failures": [doc["cases"][0]]}),
        lambda doc: doc["cases"][0].update(
            {"mismatches": [{"what": "decision", "expected": "allow", "observed": "deny"}]}
        ),
        lambda doc: doc["cases"][0].update({"observed": None}),
        lambda doc: doc["cases"][1].update({"mismatches": []}),
        lambda doc: doc["cases"][1].update({"observed": None}),
        lambda doc: doc["cases"][1]["expected"].update(
            {"effects": {"present": ["x"], "absent": [], "ok": None, "output": None}}
        ),
        lambda doc: doc["cases"][0]["expected"].update(
            {"effects": {"present": [], "absent": [], "ok": None, "output": None}}
        ),
        lambda doc: doc["cases"][0]["expected"].update(
            {"effects": {"present": [], "absent": [], "ok": None, "output": ""}}
        ),
        lambda doc: doc["cases"][0].update(
            {"call": {"action": "mcp", "server": "s", "tool": "t", "input": ["not-an-object"], "runs": False}}
        ),
    ],
    ids=[
        "exit_code_out_of_range",
        "summary_negative_seconds",
        "case_negative_seconds",
        "selfcheck_passed_with_failures",
        "selfcheck_failed_without_failures",
        "selfcheck_failure_passed_status",
        "passed_with_mismatches",
        "passed_with_null_observed",
        "failed_without_mismatches",
        "failed_with_null_observed",
        "non_allow_with_effects",
        "empty_effects",
        "empty_effects_output",
        "mcp_input_not_object",
    ],
)
def test_published_schema_rejects_invalid_invariants(mutation: Any) -> None:
    doc = document(
        judged(
            Passed(GIT[0], seen("allow", None), 0.1),
            Failed(GIT[1], seen("allow", None), (Mismatch("decision", "deny", "allow"),), 0.1),
        )
    )
    mutation(doc)
    assert not VALIDATOR.is_valid(doc)

