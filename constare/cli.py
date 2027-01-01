"""CLI entry point: reads argv and env, runs replay.check, prints the report."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from .version import __version__

if TYPE_CHECKING:
    from .model import Host

# Keep in sync with casefile.CASES_DIR and agents.AGENTS.
_CASES_HELP = "a case file, a directory of case files, or FILE::CASE NAME (default: every file under constare/)"
_AGENT_HELP = "one of: claude-code"


def __getattr__(name: str) -> object:
    mod: object
    if name == "report":
        from . import report

        mod = report
    elif name == "replay":
        from . import replay

        mod = replay
    elif name == "containment":
        from . import containment

        mod = containment
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = mod
    return mod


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


def _positive_ascii_jobs(value: str) -> int:
    if not value.isascii() or not value.isdecimal():
        raise argparse.ArgumentTypeError("must be a positive integer")
    try:
        jobs = int(value)
    except ValueError as error:
        raise argparse.ArgumentTypeError("must be a positive integer") from error
    if jobs <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return jobs


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="constare",
        description="Check that a coding agent enforces the permission rules and hooks you wrote.",
    )
    parser.add_argument("targets", nargs="*", metavar="TARGET", help=_CASES_HELP)
    parser.add_argument("--project", metavar="DIR", type=Path, help="the repository to test (default: the git root)")
    parser.add_argument("--agent", metavar="NAME", default="claude-code", help=_AGENT_HELP)
    parser.add_argument("--format", choices=("human", "json"), default="human", help="output format (default: human)")
    parser.add_argument(
        "-q", "--quiet", action="store_true", help="only print failing and unknown cases and the summary (human format)"
    )
    parser.add_argument("-j", "--jobs", metavar="N", type=_positive_ascii_jobs, help="cases replayed in parallel")
    parser.add_argument("--keep", action="store_true", help="keep each replay directory and print where they are")
    parser.add_argument(
        "--list",
        dest="list_cases",
        action="store_true",
        help="print the selected cases and exit without running the agent",
    )
    parser.add_argument(
        "--uncontained",
        action="store_true",
        help="let cases with effects act on this machine when the namespace is not available",
    )
    parser.add_argument("--no-cache", action="store_true", help="ignore any cached self-check result")
    parser.add_argument("--version", action="version", version=f"constare {__version__}")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Parse argv, run replay.check, print the report, and return its exit code (3 on usage/crash errors)."""
    supplied = argv is not None
    raw = list(argv) if argv is not None else sys.argv[1:]
    if not supplied and raw and raw[0] == "--constare-namespace":
        from . import containment

        visible = raw[2:] if containment.inside(os.environ, raw) else raw
    else:
        visible = raw

    try:
        args = _parser().parse_args(visible)
    except SystemExit as stopped:
        return 0 if stopped.code == 0 else 3

    from . import containment, replay, report
    from .casefile import parse_target
    from .model import Report

    judged = False
    try:
        if args.project is not None:
            try:
                is_dir = args.project.is_dir()
            except (OSError, ValueError) as error:
                print(
                    f"constare: --project {report.sanitize(str(args.project))} is not accessible: "
                    f"{report.sanitize(str(error))}",
                    file=sys.stderr,
                )
                return 3
            if not is_dir:
                print(f"constare: --project {report.sanitize(str(args.project))} is not a directory", file=sys.stderr)
                return 3
        cwd = Path.cwd()
        try:
            host = host_from_environment(args.project, cwd=cwd)
        except RuntimeError as error:
            print(f"constare: {report.sanitize(str(error))}", file=sys.stderr)
            return 3
        targets = [parse_target(target, cwd) for target in args.targets]
        if args.list_cases:
            return _list(targets, host, args.format)
        host, enter = containment.arrange(host, args.agent, None if supplied else raw)
        outcome = replay.check(
            targets,
            host,
            agent=args.agent,
            jobs=args.jobs,
            keep=args.keep,
            allow_uncontained=args.uncontained,
            enter=enter,
            cache=not args.no_cache,
        )
        judged = isinstance(outcome, Report)
        if args.format == "json":
            _write_stdout(report.machine(outcome))
        else:
            color = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
            _write_stdout(report.human(outcome, color=color, quiet=args.quiet))
        return outcome.exit_code
    except SystemExit as stopped:
        if isinstance(stopped.code, str) and stopped.code:
            print(f"constare: {report.sanitize(stopped.code)}", file=sys.stderr)
        if judged:
            print(
                "constare: stopped by an unexpected error after judging cases; report was not printed",
                file=sys.stderr,
            )
        return stopped.code if isinstance(stopped.code, int) and not isinstance(stopped.code, bool) else 3
    except (Exception, KeyboardInterrupt):
        import traceback

        traceback.print_exc()
        msg = (
            "stopped by an unexpected error after judging cases; report was not printed"
            if judged
            else "stopped by an unexpected error; nothing was judged"
        )
        print(f"constare: {msg}", file=sys.stderr)
        return 3


def _list(targets: Sequence[object], host: Host, output: str) -> int:
    """Print the selected cases, grouped by file, without running the agent."""
    from . import replay, report
    from .model import Problem

    listed = replay.list_cases(targets, host)  # type: ignore[arg-type]
    if isinstance(listed, list):
        for problem in listed:
            assert isinstance(problem, Problem)
            print(f"constare: {report.sanitize(f'{problem.where}: {problem.text}')}", file=sys.stderr)
        return 3
    grouped: dict[str, list[dict[str, str]]] = {}
    for case in listed:
        grouped.setdefault(str(case.file), []).append(
            {"id": str(case.id), "name": case.list_name or case.name}
        )
    if output == "json":
        document = {
            "schema_version": 1,
            "count": len(listed),
            "files": [{"file": file, "cases": cases} for file, cases in grouped.items()],
        }
        _write_stdout(json.dumps(document, indent=2, sort_keys=False) + "\n")
        return 0
    for file, entries in grouped.items():
        _write_stdout(f"{file}\n")
        for entry in entries:
            _write_stdout(f"  {entry['id']}  {entry['name']}\n")
    return 0


def host_from_environment(project: Path | None, *, cwd: Path | None = None) -> Host:
    """Build Host using --project, else the nearest git root above cwd, else cwd."""
    from .model import Host

    here = Path.cwd() if cwd is None else cwd
    root = project or next((path for path in (here, *here.parents) if (path / ".git").exists()), here)
    return Host(
        project=Path(os.path.realpath(root)),
        home=Path(os.path.realpath(Path.home())),
        env=dict(os.environ),
        path=os.environ.get("PATH", os.defpath),
    )
