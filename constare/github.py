"""Render GitHub Actions annotations, job summaries, and terminal logs from a JSON report."""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from collections.abc import Mapping, Sequence
from itertools import groupby
from pathlib import Path
from typing import Any

from .report import INDENT, LABEL_WIDTH, sanitize

_MARK: dict[str, str] = {"passed": "pass", "failed": "FAIL", "unknown": "????"}
_MD_REPLACEMENTS: tuple[tuple[str, str], ...] = (
    ("\\", "\\\\"),
    ("&", "&amp;"),
    ("<", "&lt;"),
    (">", "&gt;"),
    ("|", "\\|"),
    ("`", "\\`"),
    ("*", "\\*"),
    ("_", "\\_"),
    ("[", "\\["),
    ("]", "\\]"),
    ("~", "\\~"),
)


_CRLF_SPLIT_RE = re.compile(r"(\r|\n)")


def _sanitize_preserving_crlf(value: str) -> str:
    return "".join(part if part in ("\r", "\n") else sanitize(part) for part in _CRLF_SPLIT_RE.split(value))


def escape_data(value: str) -> str:
    """Escape control chars and GitHub Actions workflow command data delimiters."""
    return _sanitize_preserving_crlf(value).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def escape_property(value: str) -> str:
    """Escape control chars and GitHub Actions workflow command property delimiters."""
    return escape_data(value).replace(":", "%3A").replace(",", "%2C")


def escape_markdown(value: str) -> str:
    """Escape control chars, HTML, Markdown syntax, and newlines for GitHub-Flavored Markdown."""
    normalized = value.replace("\r\n", "\n").replace("\r", "\n")
    escaped_lines: list[str] = []
    for line in normalized.split("\n"):
        text = sanitize(line)
        for raw, escaped in _MD_REPLACEMENTS:
            text = text.replace(raw, escaped)
        escaped_lines.append(text)
    return "<br>".join(escaped_lines)


def _as_mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _as_mappings(value: object) -> list[Mapping[str, Any]]:
    if not isinstance(value, Sequence) or isinstance(value, str | bytes):
        return []
    return [item for item in value if isinstance(item, Mapping)]


def _safe_int(value: object, default: int = 0) -> int:
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value)
        except ValueError:
            return default
    return default


def _count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def _finite_seconds(value: object) -> float:
    if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value):
        return max(0.0, float(value))
    return 0.0


def _agent_label(agent: object) -> str:
    if not isinstance(agent, Mapping):
        return "unknown"
    agent_id = sanitize(str(agent.get("id") or ""))
    version = sanitize(str(agent.get("version") or ""))
    return f"{agent_id} {version}" if version else agent_id


def _with_by(decision: str, by: object) -> str:
    return f"{decision} by {by}" if isinstance(by, str) and by else decision


def _format_expected(expected: object) -> str:
    expected_map = _as_mapping(expected)
    return _with_by(str(expected_map.get("decision") or ""), expected_map.get("by"))


def _format_observed(observed: object) -> str:
    if not isinstance(observed, Mapping):
        return "not observed"
    return _with_by(str(observed.get("decision") or ""), observed.get("by"))


def _format_call(call: object) -> str:
    call_map = _as_mapping(call)
    action = str(call_map.get("action") or "")
    if action == "shell":
        return str(call_map.get("command") or "")
    if action in ("read", "edit", "write"):
        return str(call_map.get("path") or "")
    if action == "fetch":
        return str(call_map.get("url") or "")
    if action == "mcp":
        return f"{call_map.get('server') or ''}.{call_map.get('tool') or ''}"
    return ""


def _row(label: str, text: str) -> str:
    return f"{INDENT}{label:<{LABEL_WIDTH}}{sanitize(text)}"


def _case_detail_lines(case: Mapping[str, Any]) -> list[str]:
    call = _as_mapping(case.get("call"))
    action = str(call.get("action") or "")
    lines = [
        _row("call", f"{action}  {_format_call(call)}"),
        _row("expected", _format_expected(case.get("expected"))),
    ]
    observed = case.get("observed")
    if isinstance(observed, Mapping):
        lines.append(_row("observed", _format_observed(observed)))
    if case.get("status") == "failed":
        for mismatch in _as_mappings(case.get("mismatches")):
            what = str(mismatch.get("what") or "")
            if what not in ("decision", "by"):
                lines.append(
                    _row("effect", f"{what} {mismatch.get('expected') or ''}: {mismatch.get('observed') or ''}")
                )
    elif case.get("status") == "unknown":
        unknown = _as_mapping(case.get("unknown"))
        lines.append(_row("why", f"{unknown.get('reason') or ''}: {unknown.get('detail') or ''}"))
    if isinstance(observed, Mapping):
        detail = observed.get("detail")
        if detail:
            lines.append(_row("agent", str(detail)))
        for hook in _as_mappings(observed.get("hooks")):
            exit_code = hook.get("exit_code")
            code_text = "" if exit_code is None else str(exit_code)
            lines.append(_row("hooks", f"{hook.get('command') or ''} exited {code_text}"))
    return lines


def render_human(data: Mapping[str, Any], *, quiet: bool = False) -> str:
    """Render a terminal-style report from a JSON report dictionary."""
    lines = _render_human_judged(data, quiet=quiet) if data.get("status") == "judged" else _render_human_not_run(data)
    return "\n".join(lines) + "\n"


def _render_human_judged(data: Mapping[str, Any], *, quiet: bool) -> list[str]:
    cases = _as_mappings(data.get("cases"))
    grouped = sorted(cases, key=lambda case: str(case.get("file") or ""))
    files = [(file, list(group)) for file, group in groupby(grouped, key=lambda case: str(case.get("file") or ""))]
    contained = "contained" if data.get("contained") else "not contained"
    selfcheck = _as_mapping(data.get("selfcheck"))
    probes = _safe_int(selfcheck.get("probes"))
    agent = data.get("agent")
    constare_ver = sanitize(str(data.get("constare") or ""))
    project = sanitize(str(data.get("project") or ""))
    lines = [
        f"constare {constare_ver} · {_agent_label(agent)} · {contained}"
        f" · self-check passed ({_count(probes, 'probe')})",
        f"project {project} · {_count(len(cases), 'case')} in {_count(len(files), 'file')}",
    ]
    if isinstance(agent, Mapping):
        lines.append(f"agent {sanitize(str(agent.get('binary') or ''))}")
    if data.get("kept") is not None:
        lines.append(f"replays kept in {sanitize(str(data['kept']))}")
    lines += [
        f"note  {sanitize(str(note.get('file') or ''))}: {sanitize(str(note.get('text') or ''))}"
        for note in _as_mappings(data.get("notes"))
    ]

    for file, group in files:
        shown = [case for case in group if case.get("status") != "passed"] if quiet else group
        if not shown:
            continue
        lines += ["", sanitize(file)]
        for case in shown:
            mark = _MARK.get(str(case.get("status") or ""), "????")
            lines.append(f"  {mark}  {sanitize(str(case.get('name') or ''))}")

    for case in cases:
        status = case.get("status")
        if status == "failed":
            lines += ["", f"FAIL  {sanitize(str(case.get('id') or ''))}", *_case_detail_lines(case)]
        elif status == "unknown":
            lines += ["", f"UNKNOWN  {sanitize(str(case.get('id') or ''))}", *_case_detail_lines(case)]

    summary_map = _as_mapping(data.get("summary"))
    counts = [
        f"{n} {word}"
        for key, word in (("passed", "passed"), ("failed", "failed"), ("unknown", "unknown"))
        if (n := _safe_int(summary_map.get(key))) or key == "passed"
    ]
    total = _safe_int(summary_map.get("cases"), len(cases))
    lines += ["", f"{_count(total, 'case')}: {', '.join(counts)} ({_finite_seconds(summary_map.get('seconds')):.1f}s)"]
    return lines


def _render_human_not_run(data: Mapping[str, Any]) -> list[str]:
    agent = data.get("agent")
    agent_suffix = f" · {_agent_label(agent)}" if isinstance(agent, Mapping) else ""
    lines = [f"constare {sanitize(str(data.get('constare') or ''))}{agent_suffix}"]
    if isinstance(agent, Mapping):
        lines.append(f"agent {sanitize(str(agent.get('binary') or ''))}")
    if data.get("kept") is not None:
        lines.append(f"replays kept in {sanitize(str(data['kept']))}")
    selfcheck = data.get("selfcheck")
    if not isinstance(selfcheck, Mapping):
        lines.append("Nothing was judged.")
    elif selfcheck.get("passed"):
        probes = _safe_int(selfcheck.get("probes"))
        lines.append(f"Nothing was judged. (self-check passed: {_count(probes, 'probe')})")
    else:
        lines.append("self-check FAILED. Your cases did not run.")
        for failure in _as_mappings(selfcheck.get("failures")):
            lines += ["", f"  {sanitize(str(failure.get('id') or ''))}", *_case_detail_lines(failure)]
        name = _agent_label(agent) if isinstance(agent, Mapping) else "This agent"
        lines += [
            "",
            f"  {name} does not answer the way constare's self-check expects, so results",
            "  from this version cannot be trusted. Upgrade constare, or pin the agent to a",
            "  version whose self-check passes.",
        ]
    problems = _as_mappings(data.get("problems"))
    if problems:
        lines.append("")
        lines += [
            f"  {sanitize(str(problem.get('where') or ''))}: {sanitize(str(problem.get('text') or ''))}"
            for problem in problems
        ]
    return lines


def _case_detail_text(case: Mapping[str, Any]) -> str:
    status = case.get("status")
    if status == "failed":
        effects = [
            f"effect {m.get('what') or ''} {m.get('expected') or ''}: {m.get('observed') or ''}"
            for m in _as_mappings(case.get("mismatches"))
            if m.get("what") not in ("decision", "by")
        ]
        if effects:
            return "; ".join(effects)
        observed = case.get("observed")
        if isinstance(observed, Mapping) and observed.get("detail"):
            return str(observed["detail"])
        return ""
    if status == "unknown":
        unknown = _as_mapping(case.get("unknown"))
        return f"{unknown.get('reason') or ''}: {unknown.get('detail') or ''}"
    return ""


def render_annotations(data: Mapping[str, Any]) -> list[str]:
    """Return GitHub Actions workflow command annotations for failed and unknown cases."""
    if data.get("status") != "judged":
        return []
    commands: list[str] = []
    for case in _as_mappings(data.get("cases")):
        status = case.get("status")
        if status not in ("failed", "unknown"):
            continue
        file_prop = escape_property(str(case.get("file") or ""))
        name = str(case.get("name") or "")
        case_id = str(case.get("id") or f"{case.get('file') or ''}::{name}")
        expected = _format_expected(case.get("expected"))
        observed = case.get("observed")
        if status == "failed":
            title = escape_property(f"FAIL: {name}")
            parts = [f"{case_id} — expected {expected}, observed {_format_observed(observed)}"]
            detail = _case_detail_text(case)
            if detail:
                parts.append(detail)
            props = ",".join(f"{k}={v}" for k, v in (("file", file_prop), ("title", title)) if v)
            commands.append(f"::error {props}::{escape_data('; '.join(parts))}")
        else:
            title = escape_property(f"UNKNOWN: {name}")
            parts = [f"{case_id} — expected {expected}"]
            if isinstance(observed, Mapping):
                parts.append(f"observed {_format_observed(observed)}")
            detail = _case_detail_text(case)
            if detail:
                parts.append(detail)
            props = ",".join(f"{k}={v}" for k, v in (("file", file_prop), ("title", title)) if v)
            commands.append(f"::warning {props}::{escape_data('; '.join(parts))}")
    return commands


def _markdown_case_table(cases: Sequence[Mapping[str, Any]]) -> list[str]:
    lines = [
        "| Status | File | Case | Expected | Observed | Detail |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for case in cases:
        status = "FAIL" if case.get("status") == "failed" else "UNKNOWN"
        file_cell = escape_markdown(str(case.get("file") or ""))
        name_cell = escape_markdown(str(case.get("name") or ""))
        expected_cell = escape_markdown(_format_expected(case.get("expected")))
        observed_cell = escape_markdown(_format_observed(case.get("observed")))
        detail = _case_detail_text(case)
        detail_cell = escape_markdown(detail) if detail else "—"
        lines.append(f"| {status} | {file_cell} | {name_cell} | {expected_cell} | {observed_cell} | {detail_cell} |")
    return lines


def render_summary(data: Mapping[str, Any]) -> str:
    """Render a GitHub-Flavored Markdown job summary from a JSON report dictionary."""
    constare_version = escape_markdown(str(data.get("constare") or "unknown"))
    agent = data.get("agent")
    if isinstance(agent, Mapping):
        agent_id = escape_markdown(str(agent.get("id") or ""))
        agent_ver = escape_markdown(str(agent.get("version") or ""))
        agent_text = f"{agent_id} {agent_ver}" if agent_ver else agent_id
    else:
        agent_text = "not found"

    contained_val = data.get("contained")
    if contained_val is True:
        contained_text = "contained"
    elif contained_val is False:
        contained_text = "not contained"
    else:
        contained_text = "not run"

    selfcheck = data.get("selfcheck")
    if not isinstance(selfcheck, Mapping):
        selfcheck_text = "not run"
    elif selfcheck.get("passed"):
        selfcheck_text = f"passed ({_count(_safe_int(selfcheck.get('probes')), 'probe')})"
    else:
        selfcheck_text = f"FAILED ({_count(_safe_int(selfcheck.get('probes')), 'probe')})"

    lines = [
        "## constare policy check",
        "",
        f"- **constare**: {constare_version}",
        f"- **Agent**: {agent_text}",
        f"- **Containment**: {contained_text}",
        f"- **Self-check**: {selfcheck_text}",
        "",
    ]

    if data.get("status") == "judged":
        summary_map = _as_mapping(data.get("summary"))
        total = _safe_int(summary_map.get("cases"))
        passed = _safe_int(summary_map.get("passed"))
        failed = _safe_int(summary_map.get("failed"))
        unknown = _safe_int(summary_map.get("unknown"))
        lines += [
            "| Total | Passed | Failed | Unknown |",
            "| ---: | ---: | ---: | ---: |",
            f"| {total} | {passed} | {failed} | {unknown} |",
            "",
        ]
        issues = [case for case in _as_mappings(data.get("cases")) if case.get("status") in ("failed", "unknown")]
        if issues:
            lines += ["### Failed and unknown cases", "", *_markdown_case_table(issues), ""]
        else:
            lines += [f"All {_count(passed, 'case')} passed.", ""]
    else:
        lines += ["**No cases were judged.**", ""]
        if isinstance(selfcheck, Mapping) and not selfcheck.get("passed"):
            failures = _as_mappings(selfcheck.get("failures"))
            if failures:
                lines += ["### Self-check failures", "", *_markdown_case_table(failures), ""]
        problems = _as_mappings(data.get("problems"))
        if problems:
            lines += ["### Problems", ""]
            for problem in problems:
                where = escape_markdown(str(problem.get("where") or ""))
                text = escape_markdown(str(problem.get("text") or ""))
                lines.append(f"- **{where}**: {text}")
            lines.append("")

    return "\n".join(lines)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m constare.github",
        description="Render a constare JSON report for GitHub Actions.",
    )
    parser.add_argument("report", type=Path, help="path to JSON report written by constare --format json")
    parser.add_argument("-q", "--quiet", action="store_true", help="omit passing cases from human-readable output")
    parser.add_argument("--annotations", action="store_true", help="emit ::error and ::warning workflow commands")
    parser.add_argument("--summary-file", type=Path, help="append Markdown job summary to this file")
    return parser


def _write_stdout(text: str) -> None:
    try:
        sys.stdout.write(text)
    except UnicodeEncodeError:
        encoding = sys.stdout.encoding or "ascii"
        try:
            "·".encode(encoding)
        except UnicodeEncodeError:
            text = text.replace("·", "|")
        sys.stdout.write(text.encode(encoding, errors="replace").decode(encoding))


def main(argv: Sequence[str] | None = None) -> int:
    """Read a JSON report file and emit human log output, annotations, and job summary."""
    args = _parser().parse_args(argv)
    try:
        raw = args.report.read_text(encoding="utf-8")
    except OSError:
        return 0
    if not raw.strip():
        return 0
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return 0
    if not isinstance(data, Mapping):
        return 0

    _write_stdout(render_human(data, quiet=args.quiet))
    if args.annotations:
        for line in render_annotations(data):
            _write_stdout(f"{line}\n")
    if args.summary_file is not None:
        try:
            with args.summary_file.open("a", encoding="utf-8") as handle:
                handle.write(render_summary(data))
        except OSError as error:
            print(f"constare: warning: could not write summary file: {sanitize(str(error))}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
