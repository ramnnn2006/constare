from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from constare import github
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
from constare.report import machine

from .support import cases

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
shell = ["git push --force origin main", "git push -f origin main"]
expect = "deny"
by = "hook"
""",
    "constare/git.toml",
)


def _sample_judged_dict() -> dict[str, object]:
    asked = Seen(
        Decision.ASK,
        Mechanism.RULE,
        "Claude requested permissions to use Bash.",
        (HookRun(HOOK, 0),),
        None,
    )
    unseen = Unseen(UnseenReason.TIMEOUT, "agent timed out\nafter 30s")
    report = Report(
        constare="0.2.0",
        agent=AGENT,
        project=Path("/src/acme-api"),
        selfcheck=SelfCheck(27, ()),
        notes=(Note("constare/git.toml", "local layer is empty"),),
        verdicts=(
            Passed(GIT[0], Seen(Decision.ALLOW, None, None, (), None), 0.1),
            Passed(GIT[1], Seen(Decision.DENY, Mechanism.HOOK, None, (HookRun(HOOK, 2),), None), 0.2),
            Failed(
                GIT[2],
                asked,
                (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule")),
                0.3,
            ),
            Unknown(GIT[0], unseen, unseen.reason, unseen.detail, 30.0),
        ),
        seconds=30.6,
    )
    loaded = json.loads(machine(report))
    assert isinstance(loaded, dict)
    return loaded


def test_escape_data_and_property() -> None:
    assert github.escape_data("100%\r\nline2\rline3\nline4") == "100%25%0D%0Aline2%0Dline3%0Aline4"
    assert github.escape_property("a:b,c%d\r\ne") == "a%3Ab%2Cc%25d%0D%0Ae"


def test_escape_data_and_property_sanitize_control_ansi_and_bidi() -> None:
    raw = "bad\x00\x1b[31m\t\u202e\r\n100%:x,y"
    data = github.escape_data(raw)
    prop = github.escape_property(raw)

    for forbidden in ("\x00", "\x1b", "\t", "\u202e", "\r", "\n"):
        assert forbidden not in data
        assert forbidden not in prop

    assert data == r"bad\x00\x1b[31m\t\u202e%0D%0A100%25:x,y"
    assert prop == r"bad\x00\x1b[31m\t\u202e%0D%0A100%25%3Ax%2Cy"


def test_render_annotations_sanitizes_malicious_case_fields() -> None:
    data: dict[str, object] = {
        "status": "judged",
        "cases": [
            {
                "id": "constare/f.toml::evil\x1b[31m\n::error ::injected",
                "file": "constare/f,1:2.toml\u202e",
                "name": "evil\x1b[31m\n::add-mask::secret",
                "status": "failed",
                "expected": {"decision": "deny", "by": "hook"},
                "observed": {"decision": "allow", "by": None, "detail": "line1\r\n::warning ::fake\t\x07"},
                "mismatches": [],
            }
        ],
    }

    annotations = github.render_annotations(data)
    assert len(annotations) == 1
    line = annotations[0]
    assert "\n" not in line and "\r" not in line
    assert "\x1b" not in line and "\u202e" not in line and "\x07" not in line
    expected_prefix = (
        r"::error file=constare/f%2C1%3A2.toml\u202e,"
        r"title=FAIL%3A evil\x1b[31m%0A%3A%3Aadd-mask%3A%3Asecret::"
    )
    assert line.startswith(expected_prefix)
    assert "%0D%0A::warning ::fake" in line


def test_escape_markdown_handles_special_chars_and_newlines() -> None:
    raw = "a|b <script>&`code` *em* _u_ [link] ~t~ \\s\r\nline2\rline3\nline4"
    escaped = github.escape_markdown(raw)
    assert escaped == (
        r"a\|b &lt;script&gt;&amp;\`code\` \*em\* \_u\_ \[link\] \~t\~ \\s<br>line2<br>line3<br>line4"
    )
    control = github.escape_markdown("a\x1b[31m\t\u202eb\nnext")
    assert "\x1b" not in control and "\t" not in control and "\u202e" not in control
    assert control.endswith("<br>next")


def test_render_annotations_emits_error_and_warning_without_line_numbers() -> None:
    data = _sample_judged_dict()
    annotations = github.render_annotations(data)

    assert len(annotations) == 2
    error_line, warning_line = annotations

    assert error_line.startswith("::error file=constare/git.toml,title=FAIL%3A force pushes are stopped by the hook")
    assert "line=" not in error_line
    assert "constare/git.toml::force pushes are stopped by the hook [git push -f origin main]" in error_line
    assert "expected deny by hook" in error_line
    assert "observed ask by rule" in error_line

    assert warning_line.startswith("::warning file=constare/git.toml,title=UNKNOWN%3A read-only git commands")
    assert "line=" not in warning_line
    assert "expected allow" in warning_line
    assert "observed" not in warning_line
    assert "timeout: agent timed out%0Aafter 30s" in warning_line


def test_render_annotations_for_unknown_with_observed_decision() -> None:
    unattributed = Seen(Decision.ASK, None, None, (), None)
    verdict = Unknown(
        GIT[0],
        unattributed,
        UnseenReason.BY_NOT_REPORTED,
        "the agent did not report what made it ask",
        0.5,
    )
    report = Report("0.2.0", AGENT, Path("/src"), SelfCheck(1, ()), (), (verdict,), 0.5)
    annotations = github.render_annotations(json.loads(machine(report)))

    assert len(annotations) == 1
    assert annotations[0].startswith("::warning file=constare/git.toml,title=UNKNOWN%3A ")
    assert "observed ask; by-not-reported: the agent did not report what made it ask" in annotations[0]


def test_render_annotations_for_failed_effect_and_escaping() -> None:
    probe = cases(
        '[[case]]\nname = "write 100%, ok: yes"\nwrite = "dist/out.txt"\nexpect = "allow"\n'
        'effects = { present = ["dist/out.txt"], ok = true }\n',
        "constare/a,b:c.toml",
    )[0]
    reading = Seen(Decision.ALLOW, Mechanism.RULE, None, (), ToolResult(False, "disk\nfull%"))
    verdict = Failed(probe, reading, (Mismatch("present", "dist/out.txt", "missing"),), 0.1)
    report = Report("0.2.0", AGENT, Path("/src"), SelfCheck(1, ()), (), (verdict,), 0.1)
    data = json.loads(machine(report))

    annotations = github.render_annotations(data)
    assert len(annotations) == 1
    assert annotations[0].startswith("::error file=constare/a%2Cb%3Ac.toml,title=FAIL%3A write 100%25%2C ok%3A yes::")
    assert "effect present dist/out.txt: missing" in annotations[0]


def test_render_annotations_empty_for_not_run_and_all_passing() -> None:
    not_run = json.loads(machine(NotRun("0.2.0", None, Path("/src"), (Problem("a.toml", "bad"),), None)))
    assert github.render_annotations(not_run) == []

    passed = Report(
        "0.2.0",
        AGENT,
        Path("/src"),
        SelfCheck(1, ()),
        (),
        (Passed(GIT[0], Seen(Decision.ALLOW, None, None, (), None), 0.1),),
        0.1,
    )
    assert github.render_annotations(json.loads(machine(passed))) == []


def test_render_summary_judged_with_failures_and_unknowns() -> None:
    data = _sample_judged_dict()
    summary = github.render_summary(data)

    assert "## constare policy check" in summary
    assert "- **constare**: 0.2.0" in summary
    assert "- **Agent**: claude-code 2.1.322" in summary
    assert "- **Containment**: not contained" in summary
    assert "- **Self-check**: passed (27 probes)" in summary
    assert "| 4 | 2 | 1 | 1 |" in summary
    assert "### Failed and unknown cases" in summary
    assert (
        r"| FAIL | constare/git.toml | force pushes are stopped by the hook \[git push -f origin main\]"
        " | deny by hook | ask by rule |"
    ) in summary
    assert (
        "| UNKNOWN | constare/git.toml | read-only git commands run without asking"
        " | allow | not observed | timeout: agent timed out<br>after 30s |"
    ) in summary


def test_render_summary_all_passed() -> None:
    report = Report(
        "0.2.0",
        AGENT,
        Path("/src"),
        SelfCheck(27, ()),
        (),
        (Passed(GIT[0], Seen(Decision.ALLOW, None, None, (), None), 0.1),),
        0.1,
    )
    summary = github.render_summary(json.loads(machine(report)))

    assert "| 1 | 1 | 0 | 0 |" in summary
    assert "All 1 case passed." in summary
    assert "### Failed and unknown cases" not in summary


def test_render_summary_not_run_with_problems_and_selfcheck_failures() -> None:
    unseen = Unseen(UnseenReason.UNKNOWN_SHAPE, "bad | shape\nline2")
    sc_failure = Unknown(GIT[0], unseen, unseen.reason, unseen.detail, 0.2)
    outcome = NotRun(
        "0.2.0",
        AGENT,
        Path("/src"),
        (Problem("constare/a.toml", "unknown key | <bad>"),),
        SelfCheck(2, (sc_failure,)),
    )
    summary = github.render_summary(json.loads(machine(outcome)))

    assert "**No cases were judged.**" in summary
    assert "- **Containment**: not run" in summary
    assert "- **Self-check**: FAILED (2 probes)" in summary
    assert "### Self-check failures" in summary
    assert r"bad \| shape<br>line2" in summary
    assert "### Problems" in summary
    assert r"- **constare/a.toml**: unknown key \| &lt;bad&gt;" in summary


def test_render_human_respects_quiet_and_not_run() -> None:
    data = _sample_judged_dict()
    full = github.render_human(data, quiet=False)
    quiet = github.render_human(data, quiet=True)

    assert "  pass  " in full
    assert "  pass  " not in quiet
    assert "FAIL  constare/git.toml::force pushes are stopped by the hook [git push -f origin main]" in quiet
    assert "UNKNOWN  constare/git.toml::read-only git commands run without asking" in quiet
    assert "4 cases: 2 passed, 1 failed, 1 unknown (30.6s)" in quiet

    not_run = json.loads(machine(NotRun("0.2.0", None, Path("/src"), (Problem("a.toml", "broken"),), None)))
    nr_text = github.render_human(not_run)
    assert "Nothing was judged." in nr_text
    assert "  a.toml: broken" in nr_text


def test_main_writes_human_annotations_and_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report_path = tmp_path / "report.json"
    summary_path = tmp_path / "summary.md"
    report_path.write_text(json.dumps(_sample_judged_dict()), encoding="utf-8")

    exit_code = github.main([str(report_path), "--quiet", "--annotations", "--summary-file", str(summary_path)])

    assert exit_code == 0
    stdout = capsys.readouterr().out
    assert "  pass  " not in stdout
    assert "::error file=constare/git.toml" in stdout
    assert "::warning file=constare/git.toml" in stdout
    assert "## constare policy check" in summary_path.read_text(encoding="utf-8")


def test_main_without_flags_skips_annotations_and_summary(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    report_path = tmp_path / "report.json"
    summary_path = tmp_path / "summary.md"
    report_path.write_text(json.dumps(_sample_judged_dict()), encoding="utf-8")

    assert github.main([str(report_path)]) == 0
    stdout = capsys.readouterr().out
    assert "::error " not in stdout
    assert "::warning " not in stdout
    assert not summary_path.exists()


@pytest.mark.parametrize("content", ["", "   \n", "{not json", "[]", "null", "123"])
def test_main_ignores_missing_empty_or_invalid_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], content: str
) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(content, encoding="utf-8")

    assert github.main([str(report_path), "--annotations"]) == 0
    assert capsys.readouterr().out == ""

    assert github.main([str(tmp_path / "does-not-exist.json"), "--annotations"]) == 0
    assert capsys.readouterr().out == ""


def test_render_handles_malformed_null_fields_and_not_run_variants() -> None:
    minimal: dict[str, object] = {
        "status": "judged",
        "constare": None,
        "agent": None,
        "contained": None,
        "selfcheck": {"passed": True, "probes": None},
        "summary": None,
        "cases": [],
    }
    assert "0 cases: 0 passed (0.0s)" in github.render_human(minimal)
    summary = github.render_summary(minimal)
    assert "- **constare**: unknown" in summary
    assert "- **Agent**: not found" in summary
    assert "- **Containment**: not run" in summary
    assert "- **Self-check**: passed (0 probes)" in summary

    not_run_passed_sc: dict[str, object] = {
        "status": "not-run",
        "constare": "0.2.0",
        "agent": None,
        "selfcheck": {"passed": True, "probes": 1, "failures": []},
        "problems": [],
    }
    assert "Nothing was judged. (self-check passed: 1 probe)" in github.render_human(not_run_passed_sc)
    assert "**No cases were judged.**" in github.render_summary(not_run_passed_sc)


def test_quiet_omits_pass_only_files() -> None:
    data_cases = cases(
        '[[case]]\nname = "passes"\nread = ".env"\nexpect = "deny"\n',
        "constare/data.toml",
    )
    report = Report(
        "0.2.0",
        AGENT,
        Path("/src"),
        SelfCheck(1, ()),
        (),
        (
            Passed(data_cases[0], Seen(Decision.DENY, Mechanism.RULE, None, (), None), 0.1),
            Failed(
                GIT[2],
                Seen(Decision.ASK, Mechanism.RULE, None, (), None),
                (Mismatch("decision", "deny", "ask"),),
                0.2,
            ),
        ),
        0.3,
    )
    quiet = github.render_human(json.loads(machine(report)), quiet=True)
    assert "constare/data.toml" not in quiet
    assert "constare/git.toml" in quiet
    assert "  FAIL  force pushes are stopped by the hook" in quiet


def test_helper_runs_from_action_path_over_older_installed_package_and_constare_cwd(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parents[1]
    old_site = tmp_path / "old_site"
    old_pkg = old_site / "constare"
    old_pkg.mkdir(parents=True)
    (old_pkg / "__init__.py").write_text('__version__ = "0.2.0"\n', encoding="utf-8")
    (old_pkg / "report.py").write_text('raise RuntimeError("wrong report.py loaded")\n', encoding="utf-8")

    # Simulate running in a user project that has a `constare/` case folder without `__init__.py`.
    project_dir = tmp_path / "user-project"
    (project_dir / "constare").mkdir(parents=True)
    (project_dir / "constare" / "git.toml").write_text("", encoding="utf-8")

    report_path = tmp_path / "report.json"
    summary_path = tmp_path / "summary.md"
    report_path.write_text(json.dumps(_sample_judged_dict()), encoding="utf-8")

    env = os.environ.copy()
    env["PYTHONSAFEPATH"] = "1"
    env["PYTHONPATH"] = f"{repo}{os.pathsep}{old_site}"

    res = subprocess.run(
        [
            sys.executable,
            "-m",
            "constare.github",
            str(report_path),
            "--annotations",
            "--summary-file",
            str(summary_path),
        ],
        cwd=project_dir,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )

    assert "::error file=constare/git.toml" in res.stdout
    assert "## constare policy check" in summary_path.read_text(encoding="utf-8")


def test_defensive_handling_of_null_and_wrong_type_nested_fields() -> None:
    malformed_judged: dict[str, object] = {
        "status": "judged",
        "constare": None,
        "project": None,
        "agent": "not-a-mapping",
        "contained": "yes",
        "selfcheck": "bad",
        "notes": [None, "bad", {"file": None, "text": None}],
        "summary": "bad",
        "cases": [
            "not-a-mapping",
            {
                "id": None,
                "file": None,
                "name": None,
                "status": "failed",
                "call": None,
                "expected": None,
                "observed": None,
                "mismatches": [None, "bad", {"what": "ok", "expected": None, "observed": None}],
            },
            {
                "id": "constare/u.toml::u",
                "file": "constare/u.toml",
                "name": "u",
                "status": "unknown",
                "call": "bad",
                "expected": "bad",
                "observed": {
                    "decision": "ask",
                    "by": None,
                    "hooks": [None, "bad", {"command": None, "exit_code": None}],
                },
                "unknown": None,
            },
            {
                "id": "constare/u2.toml::u2",
                "file": "constare/u2.toml",
                "name": "u2",
                "status": "unknown",
                "expected": {"decision": "allow", "by": None},
                "observed": "not-a-mapping",
                "unknown": "bad",
            },
        ],
    }

    human_text = github.render_human(malformed_judged)
    assert "constare None" not in human_text
    assert "project None" not in human_text
    assert "effect    ok : " in human_text
    assert "hooks     " in human_text

    annotations = github.render_annotations(malformed_judged)
    assert len(annotations) == 3
    assert "observed not observed; effect ok : " in annotations[0]
    assert "observed ask" in annotations[1]
    assert "observed" not in annotations[2]

    summary = github.render_summary(malformed_judged)
    assert "- **constare**: unknown" in summary
    assert "- **Agent**: not found" in summary
    assert "| FAIL |  |  |  | not observed | effect ok :  |" in summary

    malformed_null_lists: dict[str, object] = {
        "status": "judged",
        "constare": "0.2.0",
        "cases": None,
        "notes": None,
    }
    assert "0 cases: 0 passed (0.0s)" in github.render_human(malformed_null_lists)
    assert github.render_annotations(malformed_null_lists) == []
    assert "All 0 cases passed." in github.render_summary(malformed_null_lists)

    malformed_not_run: dict[str, object] = {
        "status": "not-run",
        "constare": None,
        "agent": {"id": None, "version": None, "binary": None},
        "selfcheck": "bad",
        "problems": [None, "bad", {"where": None, "text": None}],
    }
    assert "constare None" not in github.render_human(malformed_not_run)
    assert "**No cases were judged.**" in github.render_summary(malformed_not_run)


def test_main_handles_non_utf8_stdout_and_summary_oserror(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(_sample_judged_dict()), encoding="utf-8")

    # Summary target is a directory so opening it for append raises OSError.
    bad_summary = tmp_path / "summary-dir"
    bad_summary.mkdir()
    assert github.main([str(report_path), "--summary-file", str(bad_summary)]) == 0
    captured = capsys.readouterr()
    assert "4 cases: 2 passed, 1 failed, 1 unknown" in captured.out
    assert "could not write summary file" in captured.err

    # Non-UTF-8 stdout (ascii lacks '·') falls back cleanly without raising UnicodeEncodeError.
    buffer = io.BytesIO()
    wrapper = io.TextIOWrapper(buffer, encoding="ascii", errors="strict")
    monkeypatch.setattr(sys, "stdout", wrapper)
    assert github.main([str(report_path), "--annotations"]) == 0
    wrapper.flush()
    decoded = buffer.getvalue().decode("ascii")
    assert "constare 0.2.0 | claude-code 2.1.322" in decoded
    assert "::error file=constare/git.toml" in decoded
