import json
import re
from html import unescape
from pathlib import Path, PurePosixPath
from unittest.mock import patch

import pytest

from constare.casefile import parse_file
from constare.cli import main
from constare.model import (
    AgentInfo,
    Decision,
    Failed,
    HookRun,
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
)
from constare.report import html, machine


def test_html_escapes_and_groups_cases_with_the_json_counts() -> None:
    cases = parse_file(
        '[[case]]\nname = "<script>alert(1)</script>"\nshell = "echo <test>"\nexpect = "allow"',
        PurePosixPath("constare/check.toml"),
    )
    assert isinstance(cases, tuple)
    case = cases[0]
    denied = Seen(Decision("deny"), None, "<unsafe>\x1b", (HookRun("a & b", 1),), None)
    unseen = Unseen(UnseenReason.TIMEOUT, "timeout <5>")
    outcome = Report(
        "1.0",
        AgentInfo("agent", "2", Path("agent")),
        Path("demo"),
        SelfCheck(2, ()),
        (Note("check", "note & info"),),
        (
            Passed(case, Seen(Decision("allow"), None, None, (), None), 0.1),
            Failed(case, denied, (Mismatch("decision", "allow", "deny"),), 0.1),
            Unknown(case, unseen, unseen.reason, unseen.detail, 0.1),
        ),
        0.3,
    )
    page = html(outcome)
    data = json.loads(machine(outcome))
    assert "<script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "echo &lt;test&gt;" in page and "&lt;unsafe&gt;\\x1b" in page
    assert "a &amp; b exited 1" in page and "timeout &lt;5&gt;" in page
    assert "note &amp; info" in page and "not observed" in page
    assert page.count("<h2>constare/check.toml</h2>") == 1
    assert page.count("<article ") == len(data["cases"])
    for status in ("passed", "failed", "unknown"):
        assert page.count(f'<article class="{status}">') == data["summary"][status]
    assert 'type="checkbox"' in page and "prefers-color-scheme" in page
    assert "src=" not in page and "href=" not in page


def test_html_preserves_complete_case_details() -> None:
    cases = parse_file(
        '[[case]]\nname = "write"\nwrite = "dist/out.txt"\ncontent = "<original payload>"\nexpect = "allow"\n'
        'effects = { present = ["dist/out.txt"], absent = ["~/leak.txt"], ok = true, output = "ready" }\n'
        '[[case]]\nname = "MCP"\nmcp = "tracker.search"\ninput = { query = "MCP <input>" }\nexpect = "allow"',
        PurePosixPath("constare/details.toml"),
    )
    assert isinstance(cases, tuple)
    write_case, mcp_case = cases
    passed = Seen(
        Decision.ALLOW, Mechanism.RULE, "Passed <agent>", (HookRun("echo & ready", 0),), ToolResult(True, "ready")
    )
    failed = Seen(Decision.ALLOW, Mechanism.RULE, None, (), ToolResult(False, "disk full\x1b"))
    unknown = Unseen(UnseenReason.TIMEOUT, "timeout <5>")
    outcome = Report(
        "1.0",
        AgentInfo("agent", "2", Path("agent")),
        Path("demo"),
        SelfCheck(1, ()),
        (),
        (
            Passed(write_case, passed, 0.1),
            Failed(write_case, failed, (Mismatch("ok", "true", "false"),), 0.2),
            Unknown(mcp_case, unknown, unknown.reason, unknown.detail, 0.3),
        ),
        0.6,
    )
    page = html(outcome)
    blocks = re.findall(r'<pre class="case-data">(.*?)</pre>', page, re.DOTALL)
    assert [json.loads(unescape(block)) for block in blocks] == json.loads(machine(outcome))["cases"]
    summary = page.split('<article class="passed">', 1)[1].split("<details>", 1)[0]
    for detail in (
        "present dist/out.txt",
        "absent ~/leak.txt",
        "ok true",
        "output includes ready",
        "Passed &lt;agent&gt;",
        "echo &amp; ready exited 0",
    ):
        assert detail in summary
    assert "&lt;original payload&gt;" in page and "&lt;input&gt;" in page and "disk full" in page
    assert "<original payload>" not in page and "<input>" not in page
    assert "\x1b" not in page

    failures = (outcome.verdicts[1], outcome.verdicts[2])
    assert isinstance(failures[0], Failed) and isinstance(failures[1], Unknown)
    not_run = NotRun("1.0", outcome.agent, Path("demo"), (), SelfCheck(2, failures))
    not_run_page = html(not_run)
    failure_blocks = re.findall(r'<pre class="case-data">(.*?)</pre>', not_run_page, re.DOTALL)
    expected_failures = json.loads(machine(not_run))["selfcheck"]["failures"]
    assert [json.loads(unescape(block)) for block in failure_blocks] == expected_failures
    assert "<input" not in not_run_page


def test_html_not_run_keeps_problems_separate() -> None:
    outcome = NotRun("1.0", None, Path("demo"), (Problem("config", "<bad>\nline"),), None)
    page = html(outcome)
    assert "Nothing was judged" in page and "Self-check not run" in page
    assert "<h2>Problems</h2>" in page and "config: &lt;bad&gt;\\nline" in page
    assert "<article" not in page and "<input" not in page


def test_cli_html_preserves_exit_codes(capsys: pytest.CaptureFixture[str]) -> None:
    not_run = NotRun("1.0", None, Path("demo"), (Problem("config", "missing"),), None)
    clean = Report("1.0", AgentInfo("agent", "2", Path("agent")), Path("demo"), SelfCheck(1, ()), (), (), 0)
    for outcome in (not_run, clean):
        with patch("constare.replay.check", return_value=outcome):
            assert main(["--format", "html"]) == outcome.exit_code
        assert capsys.readouterr().out == html(outcome)
