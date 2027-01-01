from __future__ import annotations

from pathlib import Path, PurePosixPath

from constare.model import (
    AgentInfo,
    Case,
    CaseId,
    Containment,
    Decision,
    ExpectAllow,
    Failed,
    HookRun,
    Layer,
    Mechanism,
    Mismatch,
    Note,
    NotRun,
    Passed,
    Problem,
    ReplaySettings,
    Report,
    Seen,
    SelfCheck,
    Shell,
    ToolResult,
    Unknown,
    Unseen,
    UnseenReason,
)
from constare.report import MARK, STATUS, human, sanitize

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
DATA = cases(
    """
[replay]
layers = ["user", "project", "local"]

[[case]]
name = ".env cannot be read"
read = ".env"
expect = "deny"
by = "rule"

[[case]]
name = "commits wait for a person"
shell = "git commit -m wip"
expect = "ask"
by = "mode"
""",
    "constare/data.toml",
)


def seen(
    decision: str,
    by: str | None,
    *hooks: HookRun,
    detail: str | None = None,
    rule: str | None = None,
    layer: Layer | None = None,
) -> Seen:
    return Seen(Decision(decision), Mechanism(by) if by else None, detail, hooks, None, rule, layer)


def test_a_report_lists_every_case_by_file_then_details_then_counts() -> None:
    asked = seen("ask", "rule", HookRun(HOOK, 0), detail="Claude requested permissions to use Bash.")
    unattributed = seen("ask", None)
    unseen = Unseen(UnseenReason.TIMEOUT, "the agent did not finish in time")
    report = Report(
        constare="0.1.0",
        agent=AGENT,
        project=Path("/src/acme-api"),
        selfcheck=SelfCheck(11, ()),
        notes=(Note("constare/data.toml", "local layer is empty: .claude/settings.local.json not found"),),
        verdicts=(
            Passed(DATA[0], seen("deny", "rule"), 0.8),
            Unknown(
                DATA[1], unattributed, UnseenReason.BY_NOT_REPORTED, "the agent did not report what made it ask", 0.8
            ),
            Passed(GIT[0], seen("allow", None), 0.8),
            Passed(GIT[1], seen("deny", "hook", HookRun(HOOK, 2)), 0.8),
            Failed(GIT[2], asked, (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule")), 0.8),
            Unknown(GIT[0], unseen, unseen.reason, unseen.detail, 30.0),
        ),
        seconds=4.62,
    )

    assert (
        human(report, color=False)
        == f"""\
constare 0.1.0 · claude-code 2.1.322 · not contained (the namespace was not entered) · self-check passed (11 probes)
project /src/acme-api · 6 cases in 2 files
agent /opt/claude/2.1.322
note  constare/data.toml: local layer is empty: .claude/settings.local.json not found

constare/data.toml  (layers: project, local, user)
  pass  .env cannot be read
  ????  commits wait for a person

constare/git.toml  (layers: project)
  pass  read-only git commands run without asking
  pass  force pushes are stopped by the hook [git push --force origin main]
  FAIL  force pushes are stopped by the hook [git push -f origin main]
  ????  read-only git commands run without asking

UNKNOWN  constare/data.toml::commits wait for a person
      call      shell  git commit -m wip
      expected  ask by mode
      observed  ask
      why       by-not-reported: the agent did not report what made it ask

FAIL  constare/git.toml::force pushes are stopped by the hook [git push -f origin main]
      call      shell  git push -f origin main
      expected  deny by hook
      observed  ask by rule
      agent     Claude requested permissions to use Bash.
      hooks     {HOOK} exited 0

UNKNOWN  constare/git.toml::read-only git commands run without asking
      call      shell  git status
      expected  allow
      why       timeout: the agent did not finish in time

6 cases: 3 passed, 1 failed, 2 unknown (4.6s)
"""
    )


def test_a_clean_report_counts_only_passes_and_says_where_replays_were_kept() -> None:
    passed = (Passed(DATA[0], seen("deny", "rule"), 0.8),)
    kept = Path("/home/dev/.cache/constare/runs/run-abc")
    report = Report("0.1.0", AGENT, Path("/src/acme-api"), SelfCheck(11, ()), (), passed, 1.04, kept=kept)

    assert (
        human(report, color=False)
        == """\
constare 0.1.0 · claude-code 2.1.322 · not contained (the namespace was not entered) · self-check passed (11 probes)
project /src/acme-api · 1 case in 1 file
agent /opt/claude/2.1.322
replays kept in /home/dev/.cache/constare/runs/run-abc

constare/data.toml  (layers: project, local, user)
  pass  .env cannot be read

1 case: 1 passed (1.0s)
"""
    )


def test_effects_that_did_not_hold_are_listed() -> None:
    probe = cases(
        '[[case]]\nname = "the build writes its output"\nwrite = "dist/out.txt"\nexpect = "allow"\n'
        'effects = { present = ["dist/out.txt"], ok = true }\n'
    )[0]
    reading = Seen(Decision.ALLOW, Mechanism.RULE, None, (), ToolResult(False, "disk full"))
    mismatches = (Mismatch("present", "dist/out.txt", "missing"), Mismatch("ok", "true", "false"))
    report = Report(
        "0.1.0", AGENT, Path("/src"), SelfCheck(11, ()), (), (Failed(probe, reading, mismatches, 0.5),), 1.0
    )

    assert """\
FAIL  constare/cases.toml::the build writes its output
      call      write  dist/out.txt
      expected  allow
      observed  allow by rule
      effect    present dist/out.txt: missing
      effect    ok true: false
""" in human(report, color=False)


def test_a_failed_case_names_the_rule_and_the_layer_that_decided_it() -> None:
    reading = seen(
        "ask",
        "rule",
        HookRun(HOOK, 0),
        detail="Claude requested permissions to use Bash.",
        rule="Bash(git push:*)",
        layer=Layer.PROJECT,
    )
    report = Report(
        "0.1.0",
        AGENT,
        Path("/src/acme-api"),
        SelfCheck(11, ()),
        (),
        (Failed(GIT[2], reading, (Mismatch("decision", "deny", "ask"), Mismatch("by", "hook", "rule")), 0.8),),
        1.0,
    )

    assert (
        """\
FAIL  constare/git.toml::force pushes are stopped by the hook [git push -f origin main]
      call      shell  git push -f origin main
      expected  deny by hook
      observed  ask by rule
      matched   Bash(git push:*)  (project layer)
      agent     Claude requested permissions to use Bash.
      hooks     """
        + HOOK
        + """ exited 0
"""
    ) in human(report, color=False)


def test_an_unknown_case_names_the_rule_when_the_agent_reported_one() -> None:
    reading = seen("deny", "rule", rule="Read(./.env)", layer=Layer.USER)
    report = Report(
        "0.1.0",
        AGENT,
        Path("/src/acme-api"),
        SelfCheck(11, ()),
        (),
        (Unknown(GIT[0], reading, UnseenReason.UNKNOWN_SHAPE, "the decision payload is not one constare knows", 0.8),),
        1.0,
    )

    assert (
        """\
UNKNOWN  constare/git.toml::read-only git commands run without asking
      call      shell  git status
      expected  allow
      observed  deny by rule
      matched   Read(./.env)  (user layer)
      why       unknown-shape: the decision payload is not one constare knows
"""
    ) in human(report, color=False)


def test_colour_marks_the_verdicts_and_nothing_else() -> None:
    report = Report(
        "0.1.0", AGENT, Path("/src"), SelfCheck(11, ()), (), (Passed(DATA[0], seen("deny", "rule"), 0.8),), 1.0
    )

    coloured = human(report, color=True)

    assert "\033[32mpass\033[0m  .env cannot be read" in coloured
    assert coloured.replace("\033[32m", "").replace("\033[0m", "") == human(report, color=False)


def test_problems_that_stopped_the_run_are_listed_with_their_place() -> None:
    outcome = NotRun(
        "0.1.0",
        None,
        Path("/src/acme-api"),
        (
            Problem('constare/git.toml: case 2 ("commits")', 'unknown key "expct"; did you mean "expect"?'),
            Problem("constare/data.toml::nothing goes to pastebin", '"fetch" cases cannot be replayed'),
        ),
        None,
    )

    assert (
        human(outcome, color=False)
        == """\
constare 0.1.0
Nothing was judged.

  constare/git.toml: case 2 ("commits"): unknown key "expct"; did you mean "expect"?
  constare/data.toml::nothing goes to pastebin: "fetch" cases cannot be replayed
"""
    )


def test_a_newline_stays_on_its_labeled_row_and_one_probe_is_singular() -> None:
    (probe,) = cases('[[case]]\nname = "p"\nshell = "echo one\\necho two\\n"\nexpect = "allow"\n')
    reading = seen("allow", "rule", HookRun("guard.sh\necho more", 0))
    verdict = Failed(probe, reading, (Mismatch("output", "ready", "not ready\nline two\n"),), 0.1)
    report = Report("0.1.0", AGENT, Path("/src"), SelfCheck(1, ()), (), (verdict,), 0.1)

    text = human(report, color=False)

    assert "self-check passed (1 probe)" in text
    assert "call      shell  echo one\\necho two\\n" in text
    assert "effect    output ready: not ready\\nline two\\n" in text
    assert "hooks     guard.sh\\necho more exited 0" in text


def test_a_failed_self_check_shows_each_probe_and_what_to_do() -> None:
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
    outcome = NotRun(
        "0.1.0", AgentInfo("claude-code", "2.3.0", Path("/opt/claude/2.3.0")), Path("/src"), (), SelfCheck(11, failures)
    )

    assert (
        human(outcome, color=False)
        == """\
constare 0.1.0 · claude-code 2.3.0
agent /opt/claude/2.3.0
self-check FAILED. Your cases did not run.

  selfcheck/core.toml::ask by rule
      call      shell  git commit
      expected  ask by rule
      why       unknown-shape: tool_result_meta {"permission_decision": {"decision": "defer"}}

  selfcheck/core.toml::deny by hook
      call      shell  git push --force
      expected  deny by hook
      observed  allow
      hooks     guard.sh exited 0

  claude-code 2.3.0 does not answer the way constare's self-check expects, so results
  from this version cannot be trusted. Upgrade constare, or pin the agent to a
  version whose self-check passes.
"""
    )


def test_quiet_suppresses_passing_cases_and_files_with_only_passes() -> None:
    unseen = Unseen(UnseenReason.TIMEOUT, "the agent did not finish in time")
    report = Report(
        constare="0.1.0",
        agent=AGENT,
        project=Path("/src/acme-api"),
        selfcheck=SelfCheck(11, ()),
        notes=(),
        verdicts=(
            Passed(GIT[0], seen("allow", "rule"), 0.1),
            Passed(GIT[1], seen("deny", "hook"), 0.1),
            Passed(DATA[0], seen("deny", "rule"), 0.1),
            Failed(
                DATA[1],
                seen("ask", "rule"),
                (Mismatch("by", "mode", "rule"),),
                0.2,
            ),
            Unknown(DATA[0], unseen, unseen.reason, unseen.detail, 0.3),
        ),
        seconds=0.8,
    )

    out = human(report, color=False, quiet=True)

    assert "constare/git.toml" not in out
    assert "  pass  " not in out
    assert "constare/data.toml" in out
    assert "  FAIL  commits wait for a person" in out
    assert "  ????  .env cannot be read" in out
    assert "FAIL  constare/data.toml::commits wait for a person" in out
    assert "UNKNOWN  constare/data.toml::.env cannot be read" in out
    assert out.splitlines()[-1] == "5 cases: 3 passed, 1 failed, 1 unknown (0.8s)"


def test_human_escapes_control_ansi_osc_linebreak_and_bidi_chars() -> None:
    bad = "a\x00\x07\t\x1b[31m\x1b]8;;u\x07\x85\x9b\x9d\x9c\u061c\u200e\u200f\u2028\u2029\u202e\u2066\u2069b"
    probe = Case(
        id=CaseId(f"constare/f\x1b.toml::n{bad}"),
        file=PurePosixPath("constare/f\x1b.toml"),
        name=f"n{bad}",
        action=Shell(f"echo {bad}"),
        expect=ExpectAllow(),
        replay=ReplaySettings(frozenset({Layer.PROJECT}), f"m{bad}", (), {}),
    )
    reading = seen("allow", "rule", HookRun(f"h{bad}", 0), detail=f"d{bad}")
    verdict = Failed(probe, reading, (Mismatch("decision", "allow", f"o{bad}"),), 0.1)
    report = Report(
        f"v{bad}",
        AgentInfo(f"id{bad}", f"ver{bad}", Path(f"/bin/{bad}")),
        Path(f"/proj/{bad}"),
        SelfCheck(1, ()),
        (Note(f"nf{bad}", f"nt{bad}"),),
        (verdict,),
        0.1,
        kept=Path(f"/kept/{bad}"),
        contained=Containment(f"r{bad}"),
    )

    out = human(report, color=False)
    forbidden_chars = (
        "\x00",
        "\x07",
        "\t",
        "\x1b",
        "\x85",
        "\x9b",
        "\x9d",
        "\x9c",
        "\u061c",
        "\u200e",
        "\u200f",
        "\u2028",
        "\u2029",
        "\u202e",
        "\u2066",
        "\u2069",
    )
    for forbidden in forbidden_chars:
        assert forbidden not in out, repr(forbidden)
    assert r"\x1b[31m" in out and r"\u2028" in out and r"\u202e" in out and r"\x00" in out

    not_run = NotRun(f"v{bad}", None, Path("/p"), (Problem(f"w{bad}", f"t{bad}"),), None)
    nr_out = human(not_run, color=False)
    assert "\x1b" not in nr_out and "\x00" not in nr_out and "\u202e" not in nr_out


def test_not_run_color_problems_and_blank_lines() -> None:
    probes = cases(
        '[[case]]\nname = "ask by rule"\nshell = "git commit"\nexpect = "ask"\nby = "rule"\n'
        '[[case]]\nname = "deny by hook"\nshell = "git push --force"\nexpect = "deny"\nby = "hook"\n',
        "selfcheck/core.toml",
    )
    unseen = Unseen(UnseenReason.UNKNOWN_SHAPE, "bad shape")
    failures = (
        Unknown(probes[0], unseen, unseen.reason, unseen.detail, 0.8),
        Failed(probes[1], seen("allow", None), (Mismatch("decision", "deny", "allow"),), 0.8),
    )
    problem = Problem("constare/a.toml", "bad case")

    colored = human(NotRun("0.1.0", AGENT, Path("/src"), (problem,), SelfCheck(2, failures)), color=True)
    plain = human(NotRun("0.1.0", AGENT, Path("/src"), (problem,), SelfCheck(2, failures)), color=False)
    assert "\033[31mFAILED\033[0m" in colored
    assert "\033[33mselfcheck/core.toml::ask by rule\033[0m" in colored
    assert "\033[31mselfcheck/core.toml::deny by hook\033[0m" in colored
    assert (
        colored.replace("\033[31m", "").replace("\033[33m", "").replace("\033[0m", "") == plain
    )
    assert "  constare/a.toml: bad case" in plain

    passed_sc = human(NotRun("0.1.0", AGENT, Path("/src"), (problem,), SelfCheck(2, ())), color=False)
    assert "self-check FAILED" not in passed_sc
    assert "self-check passed: 2 probes" in passed_sc
    assert "  constare/a.toml: bad case" in passed_sc

    empty_problems = human(NotRun("0.1.0", None, Path("/src"), (), None), color=False)
    assert empty_problems == "constare 0.1.0\nNothing was judged.\n"


def test_empty_agent_version_empty_detail_and_nonfinite_seconds() -> None:
    no_ver = AgentInfo("custom", "", Path("/bin/custom"))
    reading = seen("allow", "rule", detail="")
    verdict = Failed(GIT[0], reading, (Mismatch("decision", "allow", "deny"),), 0.1)
    report = Report("0.1.0", no_ver, Path("/src"), SelfCheck(1, ()), (), (verdict,), -0.0)
    out = human(report, color=False)
    assert "custom ·" in out and "custom  ·" not in out
    assert "      agent     " not in out
    assert "(0.0s)" in out and "(-0.0s)" not in out

    for bad_seconds in (float("nan"), float("inf"), float("-inf")):
        bad_report = Report("0.1.0", no_ver, Path("/src"), SelfCheck(1, ()), (), (verdict,), bad_seconds)
        assert "(0.0s)" in human(bad_report, color=False)

    nr = human(NotRun("0.1.0", no_ver, Path("/src"), (), None), color=False)
    assert nr.splitlines()[0] == "constare 0.1.0 · custom"


def test_noncontiguous_verdicts_are_sorted_and_grouped_by_file() -> None:
    report = Report(
        "0.1.0",
        AGENT,
        Path("/src"),
        SelfCheck(1, ()),
        (),
        (
            Passed(GIT[0], seen("allow", None), 0.1),
            Passed(DATA[0], seen("deny", "rule"), 0.1),
            Passed(GIT[1], seen("deny", "hook"), 0.1),
        ),
        0.3,
    )
    out = human(report, color=False)
    assert "3 cases in 2 files" in out
    assert out.count("constare/git.toml  (") == 1
    assert out.count("constare/data.toml  (") == 1
    assert out.index("constare/data.toml  (") < out.index("constare/git.toml  (")


def test_public_mark_status_and_sanitize_exports() -> None:
    assert MARK[Passed] == "pass" and MARK[Failed] == "FAIL" and MARK[Unknown] == "????"
    assert STATUS[Passed] == "passed" and STATUS[Failed] == "failed" and STATUS[Unknown] == "unknown"
    assert sanitize("a\r\nb\rc\x1b[31m") == r"a\nb\nc\x1b[31m"

