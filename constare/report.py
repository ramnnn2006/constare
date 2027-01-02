"""Pure rendering of an Outcome as terminal text, JSON or HTML."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Mapping
from html import escape
from itertools import groupby
from typing import assert_never

from .model import (
    JSON,
    Action,
    AgentInfo,
    Case,
    Decision,
    Edit,
    ExpectAllow,
    Expectation,
    Failed,
    Fetch,
    FrozenJSON,
    Layer,
    McpCall,
    Mechanism,
    NotRun,
    Outcome,
    Passed,
    Read,
    Reading,
    Report,
    Seen,
    Shell,
    Unknown,
    Verdict,
    Write,
)

LABEL_WIDTH = 10
INDENT = "      "
RED, GREEN, YELLOW, RESET = "\033[31m", "\033[32m", "\033[33m", "\033[0m"
COLORS = {"pass": GREEN, "FAIL": RED, "FAILED": RED, "????": YELLOW, "UNKNOWN": YELLOW}
MARK: dict[type[Verdict], str] = {Passed: "pass", Failed: "FAIL", Unknown: "????"}
STATUS: dict[type[Verdict], str] = {Passed: "passed", Failed: "failed", Unknown: "unknown"}
SCHEMA = 1
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")


def _escape_char(match: re.Match[str]) -> str:
    char = match.group(0)
    if char == "\n":
        return "\\n"
    if char == "\t":
        return "\\t"
    code = ord(char)
    return f"\\x{code:02x}" if code <= 0xFF else f"\\u{code:04x}"


def sanitize(text: str) -> str:
    return _CONTROL_RE.sub(_escape_char, text.replace("\r\n", "\n").replace("\r", "\n"))


def _paint(kind: str, text: str, color: bool) -> str:
    return f"{COLORS[kind]}{text}{RESET}" if color else text


def _agent_label(agent: AgentInfo) -> str:
    agent_id, version = sanitize(agent.id), sanitize(agent.version)
    return f"{agent_id} {version}" if version else agent_id


def _finite_seconds(value: float) -> float:
    return max(0.0, value) if math.isfinite(value) else 0.0


def _safe_seconds(value: float) -> float:
    rounded = round(_finite_seconds(value), 2)
    return 0.0 if rounded == 0.0 else rounded


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _row(label: str, text: str) -> str:
    return f"{INDENT}{label:<{LABEL_WIDTH}}{sanitize(text)}"


def human(outcome: Outcome, *, color: bool, quiet: bool = False) -> str:
    """Render a terminal report. When `quiet` is true, omit passing cases and pass-only files."""
    if isinstance(outcome, Report):
        lines = _report(outcome, color=color, quiet=quiet)
    else:
        lines = _not_run(outcome, color=color)
    return "\n".join(lines) + "\n"


def _report(report: Report, *, color: bool, quiet: bool = False) -> list[str]:
    verdicts = report.verdicts
    grouped = sorted(verdicts, key=lambda verdict: verdict.case.file)
    files = [(str(file), list(group)) for file, group in groupby(grouped, key=lambda verdict: verdict.case.file)]
    contained = (
        "contained" if report.contained.reason is None else f"not contained ({sanitize(report.contained.reason)})"
    )
    lines = [
        f"constare {sanitize(report.constare)} · {_agent_label(report.agent)} · {contained}"
        f" · self-check passed ({_count(report.selfcheck.probes, 'probe')})",
        f"project {sanitize(str(report.project))} · {_count(len(verdicts), 'case')} in {_count(len(files), 'file')}",
        f"agent {sanitize(str(report.agent.binary))}",
    ]
    if report.kept is not None:
        lines.append(f"replays kept in {sanitize(str(report.kept))}")
    lines += [f"note  {sanitize(note.file)}: {sanitize(note.text)}" for note in report.notes]

    for file, group in files:
        shown = [verdict for verdict in group if not isinstance(verdict, Passed)] if quiet else group
        if not shown:
            continue
        layers = [layer for layer in Layer if layer in group[0].case.replay.layers]
        lines += ["", f"{sanitize(file)}  (layers: {', '.join(layers) or 'none'}{_mode(group[0].case)})"]
        for verdict in shown:
            mark = MARK[type(verdict)]
            lines.append(f"  {_paint(mark, mark, color)}  {sanitize(verdict.case.name)}")

    for verdict in verdicts:
        if isinstance(verdict, Failed):
            lines += ["", f"{_paint('FAIL', 'FAIL', color)}  {sanitize(verdict.case.id)}", *_failed(verdict)]
        elif isinstance(verdict, Unknown):
            lines += ["", f"{_paint('UNKNOWN', 'UNKNOWN', color)}  {sanitize(verdict.case.id)}", *_unknown(verdict)]

    counts = [
        f"{n} {word}"
        for kind, word in ((Passed, "passed"), (Failed, "failed"), (Unknown, "unknown"))
        if (n := sum(isinstance(verdict, kind) for verdict in verdicts)) or kind is Passed
    ]
    lines += ["", f"{_count(len(verdicts), 'case')}: {', '.join(counts)} ({_finite_seconds(report.seconds):.1f}s)"]
    return lines


def _not_run(outcome: NotRun, *, color: bool) -> list[str]:
    agent = f" · {_agent_label(outcome.agent)}" if outcome.agent is not None else ""
    lines = [f"constare {sanitize(outcome.constare)}{agent}"]
    if outcome.agent is not None:
        lines.append(f"agent {sanitize(str(outcome.agent.binary))}")
    if outcome.kept is not None:
        lines.append(f"replays kept in {sanitize(str(outcome.kept))}")
    if outcome.selfcheck is None:
        lines.append("Nothing was judged.")
    elif outcome.selfcheck.passed:
        lines.append(f"Nothing was judged. (self-check passed: {_count(outcome.selfcheck.probes, 'probe')})")
    else:
        lines.append(f"self-check {_paint('FAILED', 'FAILED', color)}. Your cases did not run.")
        for failure in outcome.selfcheck.failures:
            kind = "FAIL" if isinstance(failure, Failed) else "UNKNOWN"
            lines += [
                "",
                f"  {_paint(kind, sanitize(failure.case.id), color)}",
                *(_failed(failure) if isinstance(failure, Failed) else _unknown(failure)),
            ]
        name = _agent_label(outcome.agent) if outcome.agent is not None else "This agent"
        lines += [
            "",
            f"  {name} does not answer the way constare's self-check expects, so results",
            "  from this version cannot be trusted. Upgrade constare, or pin the agent to a",
            "  version whose self-check passes.",
        ]
    if outcome.problems:
        lines.append("")
        lines += [f"  {sanitize(problem.where)}: {sanitize(problem.text)}" for problem in outcome.problems]
    return lines


def _mode(case: Case) -> str:
    replay = case.replay
    mode = sanitize(replay.mode)
    if replay.mode_from_config:
        return "" if replay.mode == "default" else f" · mode: {mode} from your settings"
    return f" · mode: {mode}"


def _with_by(decision: Decision, by: Mechanism | None) -> str:
    return f"{decision} by {by}" if by is not None else str(decision)


def _target(action: Action) -> str:
    match action:
        case Shell(command):
            return command
        case Read(path) | Edit(path) | Write(path, _):
            return str(path)
        case Fetch(url):
            return url
        case McpCall(server, tool, _):
            return f"{server}.{tool}"
        case _:
            assert_never(action)


def _detail_head(case: Case) -> list[str]:
    return [
        _row("call", f"{case.kind}  {_target(case.action)}"),
        _row("expected", _with_by(case.expect.decision, case.expect.by)),
    ]


def _said(reading: Seen) -> list[str]:
    lines = [_row("agent", reading.detail)] if reading.detail else []
    return lines + [_row("hooks", f"{hook.command} exited {hook.exit_code}") for hook in reading.hooks]


def _failed(verdict: Failed) -> list[str]:
    lines = [*_detail_head(verdict.case), _row("observed", _with_by(verdict.reading.decision, verdict.reading.by))]
    lines += [
        _row("effect", f"{mismatch.what} {mismatch.expected}: {mismatch.observed}")
        for mismatch in verdict.mismatches
        if mismatch.what not in ("decision", "by")
    ]
    return lines + _said(verdict.reading)


def _unknown(verdict: Unknown) -> list[str]:
    lines = _detail_head(verdict.case)
    if isinstance(verdict.reading, Seen):
        lines.append(_row("observed", _with_by(verdict.reading.decision, verdict.reading.by)))
    lines.append(_row("why", f"{verdict.reason}: {verdict.detail}"))
    return lines + (_said(verdict.reading) if isinstance(verdict.reading, Seen) else [])


_STYLE = """
:root { color-scheme: light dark; --edge: #ccd5dc; --accent: #075985; --alert: #a12b12 }
@media (prefers-color-scheme: dark) {
  :root { --edge: #465360; --accent: #8dd7ff; --alert: #ffb49b }
}
body { max-width: 64rem; margin: auto; padding: 1.5rem; font: 1rem/1.5 system-ui; overflow-wrap: anywhere }
h1, h2, h3, p { margin: .5rem 0 }
h2 { margin-top: 2rem; font-size: 1.15rem; color: var(--accent) }
article { border: 1px solid var(--edge); border-left: .3rem solid var(--alert); padding: .75rem; margin: .75rem 0 }
.passed { border-left-color: var(--accent) }
pre { white-space: pre-wrap; margin: .5rem 0 }
label { cursor: pointer; font-weight: bold }
#issues:checked ~ section .passed, #issues:checked ~ .clean { display: none }
"""


def _html_text(value: object) -> str:
    return escape(sanitize(str(value)))


def _html_case(verdict: Verdict) -> str:
    status = STATUS[type(verdict)]
    if isinstance(verdict, Failed):
        rows = _failed(verdict)
    elif isinstance(verdict, Unknown):
        rows = _unknown(verdict)
        if not isinstance(verdict.reading, Seen):
            rows.insert(2, _row("observed", "not observed"))
    else:
        observed = _with_by(verdict.reading.decision, verdict.reading.by)
        rows = [*_detail_head(verdict.case), _row("observed", observed)]
        expect = verdict.case.expect
        if isinstance(expect, ExpectAllow) and expect.effects is not None:
            effects = expect.effects
            rows.extend(_row("effect", f"present {path}") for path in effects.present)
            rows.extend(_row("effect", f"absent {path}") for path in effects.absent)
            if effects.ok is not None:
                rows.append(_row("effect", f"ok {str(effects.ok).lower()}"))
            if effects.output is not None:
                rows.append(_row("effect", f"output includes {effects.output}"))
        rows.extend(_said(verdict.reading))
    details = "\n".join(escape(row.removeprefix(INDENT)) for row in rows)
    # Keep the compact summary readable, but retain every field exported by JSON.
    # Escape each line separately so the indented data stays copyable.
    case_data = "\n".join(
        _html_text(line) for line in json.dumps(_case_entry(verdict), indent=2, allow_nan=False).split("\n")
    )
    return (
        f'<article class="{status}"><h3>{status.upper()} · {_html_text(verdict.case.name)}</h3>'
        f"<pre>{details}</pre>"
        '<details><summary>All case details (JSON)</summary>'
        f'<pre class="case-data">{case_data}</pre></details></article>'
    )


def html(outcome: Outcome) -> str:
    """Render one offline document. All case data stays in escaped text nodes."""
    lines = [
        '<!doctype html><html lang="en"><head><meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f"<title>constare report</title><style>{_STYLE}</style></head><body>",
        f"<h1>constare {_html_text(outcome.constare)}</h1>",
        f"<p>Project <code>{_html_text(outcome.project)}</code></p>",
    ]
    if outcome.agent is not None:
        lines.append(f"<p>Agent {escape(_agent_label(outcome.agent))} · {_html_text(outcome.agent.binary)}</p>")
    if outcome.kept is not None:
        lines.append(f"<p>Replays kept in {_html_text(outcome.kept)}</p>")
    check = outcome.selfcheck
    if check is None:
        lines.append("<p>Self-check not run</p>")
    else:
        result = "passed" if check.passed else "failed"
        lines.append(f"<p>Self-check {result} ({_count(check.probes, 'probe')})</p>")

    if isinstance(outcome, NotRun):
        lines.append("<h2>Not run</h2><p>Nothing was judged. 0 cases.</p>")
        if check and check.failures:
            lines.append("<h2>Self-check failures</h2>")
            for failure in check.failures:
                lines.append(f"<p>{_html_text(failure.case.id)}</p>")
                lines.append(_html_case(failure))
        if outcome.problems:
            lines.append("<section><h2>Problems</h2>")
            lines.extend(f"<p>{_html_text(p.where)}: {_html_text(p.text)}</p>" for p in outcome.problems)
            lines.append("</section>")
    else:
        reason = outcome.contained.reason
        containment = "Contained" if reason is None else f"Not contained ({_html_text(reason)})"
        statuses = [STATUS[type(v)] for v in outcome.verdicts]
        counts = " · ".join(f"{statuses.count(key)} {key}" for key in ("passed", "failed", "unknown"))
        lines.append(f"<p>{containment}</p><p><strong>{_count(len(statuses), 'case')} · {counts}</strong></p>")
        if outcome.notes:
            lines.append("<section><h2>Notes</h2>")
            lines.extend(f"<p>{_html_text(n.file)}: {_html_text(n.text)}</p>" for n in outcome.notes)
            lines.append("</section>")
        lines.append('<input type="checkbox" id="issues"><label for="issues"> Show only failures and unknowns</label>')
        ordered = sorted(outcome.verdicts, key=lambda v: v.case.file)
        for file, group in groupby(ordered, key=lambda v: v.case.file):
            cases = list(group)
            first = cases[0].case
            layers = ", ".join(layer for layer in Layer if layer in first.replay.layers) or "none"
            lines.append('<section class="clean">' if all(isinstance(v, Passed) for v in cases) else "<section>")
            lines.append(f"<h2>{_html_text(file)}</h2><p>Layers: {escape(layers + _mode(first))}</p>")
            lines.extend(_html_case(v) for v in cases)
            lines.append("</section>")
    lines.append("</body></html>")
    return ("\n".join(lines) + "\n").encode("ascii", "xmlcharrefreplace").decode("ascii")


def machine(outcome: Outcome) -> str:
    """Render an Outcome as an ASCII JSON document conforming to report.schema.json."""
    report = outcome if isinstance(outcome, Report) else None
    verdicts = report.verdicts if report is not None else ()
    statuses = [STATUS[type(verdict)] for verdict in verdicts]
    agent = outcome.agent
    selfcheck = outcome.selfcheck
    document: dict[str, JSON] = {
        "schema": SCHEMA,
        "constare": outcome.constare,
        "agent": {"id": agent.id, "version": agent.version, "binary": str(agent.binary)} if agent is not None else None,
        "project": str(outcome.project),
        "kept": str(outcome.kept) if outcome.kept is not None else None,
        "status": "judged" if report is not None else "not-run",
        "contained": bool(report.contained) if report is not None else None,
        "selfcheck": (
            {
                "passed": selfcheck.passed,
                "probes": selfcheck.probes,
                "failures": [_case_entry(failure) for failure in selfcheck.failures],
            }
            if selfcheck is not None
            else None
        ),
        "notes": [{"file": note.file, "text": note.text} for note in (report.notes if report is not None else ())],
        "problems": [
            {"where": problem.where, "text": problem.text}
            for problem in (outcome.problems if isinstance(outcome, NotRun) else ())
        ],
        "summary": {
            "cases": len(verdicts),
            "passed": statuses.count("passed"),
            "failed": statuses.count("failed"),
            "unknown": statuses.count("unknown"),
            "exit_code": int(outcome.exit_code),
            "seconds": _safe_seconds(report.seconds) if report is not None else None,
        },
        "cases": [_case_entry(verdict) for verdict in verdicts],
    }
    return json.dumps(document, indent=2, allow_nan=False) + "\n"


def _case_entry(verdict: Verdict) -> JSON:
    case = verdict.case
    entry: dict[str, JSON] = {
        "id": case.id,
        "file": str(case.file),
        "name": case.name,
        "status": STATUS[type(verdict)],
        "call": _call_entry(case),
        "expected": _expected_entry(case.expect),
        "observed": _observed_entry(verdict.reading),
    }
    if isinstance(verdict, Unknown):
        entry["unknown"] = {"reason": verdict.reason.value, "detail": verdict.detail}
    else:
        entry["mismatches"] = [
            {"what": mismatch.what, "expected": mismatch.expected, "observed": mismatch.observed}
            for mismatch in (verdict.mismatches if isinstance(verdict, Failed) else ())
        ]
    entry["seconds"] = _safe_seconds(verdict.seconds)
    return entry


def _thaw(value: FrozenJSON) -> JSON:
    if isinstance(value, Mapping):
        return {key: _thaw(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [_thaw(item) for item in value]
    return value


def _call_entry(case: Case) -> JSON:
    fields: dict[str, JSON]
    match case.action:
        case Shell(command):
            fields = {"command": command}
        case Read(path) | Edit(path):
            fields = {"path": str(path)}
        case Write(path, content):
            fields = {"path": str(path), "content": content}
        case Fetch(url):
            fields = {"url": url}
        case McpCall(server, tool, arguments):
            fields = {"server": server, "tool": tool, "input": _thaw(arguments)}
        case _:
            assert_never(case.action)
    return {"action": case.kind, **fields, "runs": case.checks_effects}


def _expected_entry(expect: Expectation) -> JSON:
    effects = expect.effects if isinstance(expect, ExpectAllow) else None
    return {
        "decision": expect.decision.value,
        "by": expect.by.value if expect.by is not None else None,
        "effects": (
            {
                "present": [str(path) for path in effects.present],
                "absent": [str(path) for path in effects.absent],
                "ok": effects.ok,
                "output": effects.output,
            }
            if effects is not None
            else None
        ),
    }


def _observed_entry(reading: Reading) -> JSON:
    if not isinstance(reading, Seen):
        return None
    return {
        "decision": reading.decision.value,
        "by": reading.by.value if reading.by is not None else None,
        "detail": reading.detail,
        "hooks": [{"command": hook.command, "exit_code": hook.exit_code} for hook in reading.hooks],
        "result": {"ok": reading.result.ok, "text": reading.result.text} if reading.result is not None else None,
    }
