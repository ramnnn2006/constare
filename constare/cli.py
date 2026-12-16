"""`constare [TARGET ...] [--project DIR] [--agent NAME] [--format human|json] [-q] [-j N] [--keep] [--uncontained]`

The process boundary: argv and the environment are read here and nowhere else.
"""

from __future__ import annotations

import argparse
import os
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path
from typing import TYPE_CHECKING

from .version import __version__

if TYPE_CHECKING:
    from .model import Host


def __getattr__(name: str) -> object:
    if name == "report":
        from . import report

        globals()["report"] = report
        return report
    if name == "replay":
        from . import replay

        globals()["replay"] = replay
        return replay
    if name == "containment":
        from . import containment

        globals()["containment"] = containment
        return containment
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def main(argv: Sequence[str] | None = None) -> int:
    """Parse arguments, build Host, call replay.check, print the report, return the exit code.

    Started from the command line on a machine where bwrap can start a
    namespace, the process plans the suite and then re-executes into it.
    Called with `argv`, it stays in the caller's process.

    Usage errors and a `--project` that is not a directory exit 3, like every
    other run that judged nothing. An unexpected error, including an
    interrupt, also exits 3, so a crash is never mistaken for a failed or a
    passed case. A printed report is the only thing on stdout. Help, version,
    a usage error and that stop do not print a report.
    """
    supplied = argv is not None
    raw = list(argv) if argv is not None else sys.argv[1:]
    if not supplied and raw and raw[0].startswith("--constare-"):
        from . import containment

        visible = raw[2:] if containment.inside(os.environ, raw) else raw
    else:
        visible = raw

    if visible and visible[0] == "init":
        return _run_init(visible[1:])

    if "-h" in visible or "--help" in visible:
        from .agents import AGENTS
        from .casefile import CASES_DIR

        cases_help = (
            "a case file, a directory of case files, or FILE::CASE NAME "
            f"(default: every file under {CASES_DIR}/)"
        )
        agent_help = f"one of: {', '.join(sorted(AGENTS))}"
    else:
        cases_help = ""
        agent_help = ""

    parser = argparse.ArgumentParser(
        prog="constare",
        description="Check that a coding agent enforces the permission rules and hooks you wrote.",
    )
    parser.add_argument("targets", nargs="*", metavar="TARGET", help=cases_help)
    parser.add_argument("--project", metavar="DIR", type=Path, help="the repository to test (default: the git root)")
    parser.add_argument("--agent", metavar="NAME", default="claude-code", help=agent_help)
    parser.add_argument("--format", choices=("human", "json"), default="human", help="output format (default: human)")
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="only print failing and unknown cases and the summary (human format)",
    )
    parser.add_argument("-j", "--jobs", metavar="N", type=int, help="cases replayed in parallel")
    parser.add_argument("--keep", action="store_true", help="keep each replay directory and print where they are")
    parser.add_argument(
        "--uncontained",
        action="store_true",
        help="let cases with effects act on this machine when the namespace is not available",
    )
    parser.add_argument("--no-cache", action="store_true", help="ignore any cached self-check result")
    parser.add_argument("--version", action="version", version=f"constare {__version__}")
    try:
        args = parser.parse_args(visible)
    except SystemExit as stopped:
        return 0 if stopped.code == 0 else 3

    if args.project is not None and not args.project.is_dir():
        print(f"constare: --project {args.project} is not a directory", file=sys.stderr)
        return 3
    if args.jobs is not None and args.jobs <= 0:
        print(f"constare: --jobs must be a positive integer, got {args.jobs}", file=sys.stderr)
        return 3

    from . import containment, replay, report
    from .casefile import parse_target

    try:
        host = host_from_environment(args.project)
        targets = [parse_target(target, Path.cwd()) for target in args.targets]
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
        if args.format == "json":
            sys.stdout.write(report.machine(outcome))
        else:
            color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
            sys.stdout.write(report.human(outcome, color=color, quiet=args.quiet))
        return outcome.exit_code
    except (Exception, KeyboardInterrupt):
        traceback.print_exc()
        print("constare: stopped by an unexpected error; nothing was judged", file=sys.stderr)
        return 3


def _run_init(argv: Sequence[str]) -> int:
    """Scaffold starter `constare/*.toml` files from `.claude/settings*.json`."""
    parser = argparse.ArgumentParser(
        prog="constare init",
        description="Scaffold starter constare/*.toml case files from .claude/settings.json.",
    )
    parser.add_argument(
        "--project",
        metavar="DIR",
        type=Path,
        help="the repository to scaffold (default: the git root)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="overwrite existing constare/*.toml files",
    )
    try:
        args = parser.parse_args(argv)
    except SystemExit as stopped:
        return 0 if stopped.code == 0 else 3

    if args.project is not None and not args.project.is_dir():
        print(f"constare: --project {args.project} is not a directory", file=sys.stderr)
        return 3

    from .scaffold import InitError, scaffold

    try:
        project = host_from_environment(args.project).project
        result = scaffold(project, force=args.force)
    except InitError as error:
        print(f"constare init: {error}", file=sys.stderr)
        return 3
    except (Exception, KeyboardInterrupt):
        traceback.print_exc()
        print("constare: stopped by an unexpected error; nothing was judged", file=sys.stderr)
        return 3

    noun = "case" if result.case_count == 1 else "cases"
    for path in result.created:
        rel = path.relative_to(project).as_posix()
        print(f"created {rel} ({result.case_count} {noun})")
    return 0


def host_from_environment(project: Path | None) -> Host:
    """Project: --project, else the git root of the cwd, else the cwd. Resolved with realpath."""
    from .model import Host

    cwd = Path.cwd()
    root = project or next((path for path in (cwd, *cwd.parents) if (path / ".git").exists()), cwd)
    return Host(
        project=Path(os.path.realpath(root)),
        home=Path(os.path.realpath(Path.home())),
        env=dict(os.environ),
        path=os.environ.get("PATH", os.defpath),
    )
