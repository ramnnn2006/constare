"""Run a suite: plan, self-check, replay every case, and judge."""

from __future__ import annotations

import hashlib
import json
import os
import secrets
import stat
import time
from collections.abc import Callable, Mapping, Sequence
from contextlib import suppress
from dataclasses import dataclass, replace
from difflib import get_close_matches
from pathlib import Path, PurePosixPath

from . import casefile, workspace
from .agents import AGENTS, Agent, BatchAgent, CacheableAgent, Capabilities, capabilities
from .casefile import Target
from .judge import judge
from .model import (
    ActionKind,
    AgentInfo,
    Case,
    Edit,
    ExpectAllow,
    Fetch,
    Host,
    McpCall,
    Note,
    NotRun,
    Outcome,
    Passed,
    Problem,
    Read,
    Reading,
    ReplayPath,
    ReplaySettings,
    Report,
    Root,
    SelfCheck,
    Shell,
    SourcePath,
    Verdict,
    Write,
)  # fmt: skip
from .version import __version__
from .workspace import Runs, runs_dir

DEFAULT_TIMEOUT = 30.0
MAX_DEFAULT_JOBS = 8
SELFCHECK_DIR = PurePosixPath("selfcheck")
CACHE_DIR_NAME = "selfcheck-cache"
_SHARED_NAMES = frozenset(("CLAUDE.md", "CLAUDE.local.md", ".claude.json", ".mcp.json"))
_CACHE_SOURCES = ("replay.py", "judge.py", "workspace.py", "containment.py")
_JSON_SEPS = (",", ":")


def cache_dir(host: Host) -> Path:
    """Self-check cache location, outside `runs/` so contained runs cannot write it."""
    return runs_dir(host).parent / CACHE_DIR_NAME


def check(
    targets: Sequence[Target],
    host: Host,
    *,
    agent: str = "claude-code",
    jobs: int | None = None,
    keep: bool = False,
    allow_uncontained: bool = False,
    enter: Callable[[Sequence[Case]], Problem | None] | None = None,
    batch: bool = True,
    cache: bool = True,
) -> Outcome:
    """Load, plan, self-check, replay, and judge. Never raises for user error."""
    started = time.monotonic()

    def not_run(*problems: Problem) -> NotRun:
        return NotRun(__version__, None, host.project, problems, None, None)

    if agent not in AGENTS:
        known = sorted(AGENTS)
        close = get_close_matches(agent.lower(), known, n=1)
        hint = f'did you mean "{close[0]}"?' if close else f"known: {', '.join(known)}"
        return not_run(Problem("--agent", f'unknown agent "{agent}"; {hint}'))
    if jobs is not None and (isinstance(jobs, bool) or jobs <= 0):
        return not_run(Problem("--jobs", f"--jobs must be a positive integer, got {jobs}"))
    adapter = AGENTS[agent](host)

    cases = casefile.load(targets, host.project)
    if isinstance(cases, list):
        return not_run(*(Problem(f"{e.file}: {e.where}", e.message) for e in cases))
    if not cases:
        where = f"{casefile.CASES_DIR}/" if not targets else "the given targets"
        return not_run(Problem(str(host.project), f"no cases found in {where}"))

    loaded = _read_selfcheck(adapter)
    if isinstance(loaded, list):
        return not_run(*loaded)
    probes, selfcheck_bytes = loaded
    cases, probes = in_configured_modes(adapter, cases), in_configured_modes(adapter, probes)
    selected = select_probes(probes, cases, host, allow_uncontained)
    runnable = tuple(p for p in selected if not _acts_outside(p, host, allow_uncontained))
    problems = plan(cases, capabilities(probes), host, allow_uncontained)
    problems += _claims_whose_probes_cannot_run(cases, probes, runnable, host, allow_uncontained)
    notes: list[Note] = []
    for using in _by_file(cases).values():
        found, noted = adapter.inspect(using[0].replay, using)
        problems += found
        notes += noted
    if problems:
        return not_run(*problems)
    if enter is not None and (problem := enter(cases)) is not None:
        return not_run(problem)

    workers = jobs if jobs is not None else min(os.cpu_count() or 1, MAX_DEFAULT_JOBS)
    use_batch, use_cache = batch and not keep, cache and not keep
    with Runs(host, keep) as runs:
        kept = runs.directory if keep else None
        info = adapter.probe(runs.new("probe"))
        if isinstance(info, Problem):
            return NotRun(__version__, None, host.project, (info,), None, kept)
        selfcheck = _run_selfcheck(
            adapter, info, runnable, host, runs, workers,
            batch=use_batch, cache=use_cache, selfcheck_bytes=selfcheck_bytes,
        )
        if not selfcheck.passed:
            return NotRun(__version__, info, host.project, (), selfcheck, kept)
        verdicts = run(adapter, info, cases, host, runs, workers, batch=use_batch)
    return Report(
        __version__, info, host.project, selfcheck, tuple(notes), tuple(verdicts),
        time.monotonic() - started, kept, host.contained,
    )


def list_cases(targets: Sequence[Target], host: Host) -> tuple[Case, ...] | list[Problem]:
    """Load and validate the selected cases without looking for an agent or running anything."""
    cases = casefile.load(targets, host.project)
    if isinstance(cases, list):
        return [Problem(f"{error.file}: {error.where}", error.message) for error in cases]
    if not cases:
        where = f"{casefile.CASES_DIR}/" if not targets else "the given targets"
        return [Problem(str(host.project), f"no cases found in {where}")]
    return cases


def _by_file(cases: Sequence[Case]) -> dict[PurePosixPath, list[Case]]:
    grouped: dict[PurePosixPath, list[Case]] = {}
    for case in cases:
        grouped.setdefault(case.file, []).append(case)
    return grouped


def _read_selfcheck(adapter: Agent) -> tuple[tuple[Case, ...], tuple[tuple[str, bytes], ...]] | list[Problem]:
    probes: list[Case] = []
    raw_files: list[tuple[str, bytes]] = []
    problems: list[Problem] = []
    try:
        entries = sorted(adapter.selfcheck.iterdir(), key=lambda entry: entry.name)
    except OSError as error:
        return [Problem(str(SELFCHECK_DIR), str(error))]
    for entry in entries:
        if not entry.name.endswith(".toml"):
            continue
        path = SELFCHECK_DIR / entry.name
        try:
            if not entry.is_file():
                continue
            raw = entry.read_bytes()
            text = raw.decode("utf-8")
        except (OSError, UnicodeDecodeError) as error:
            problems.append(Problem(str(path), str(error)))
            continue
        parsed = casefile.parse_file(text, path)
        if isinstance(parsed, list):
            problems.extend(Problem(f"{e.file}: {e.where}", e.message) for e in parsed)
        else:
            raw_files.append((entry.name, raw))
            probes.extend(parsed)
    return problems or (tuple(probes), tuple(raw_files))


def _selfcheck_cases(adapter: Agent) -> tuple[Case, ...] | list[Problem]:
    loaded = _read_selfcheck(adapter)
    return loaded if isinstance(loaded, list) else loaded[0]


def in_configured_modes(adapter: Agent, cases: Sequence[Case]) -> tuple[Case, ...]:
    """Fill each case file's mode from adapter config when the file omits one."""
    settings_by_file = {}
    for file, using in _by_file(cases).items():
        settings = using[0].replay
        if settings.mode_from_config:
            settings = replace(settings, mode=adapter.configured_mode(settings))
        settings_by_file[file] = settings
    return tuple(replace(case, replay=settings_by_file[case.file]) for case in cases)


def plan(cases: Sequence[Case], caps: Capabilities, host: Host, allow_uncontained: bool = False) -> list[Problem]:
    """Reject cases the self-check does not cover, uncontained effects, and invalid file layouts."""
    problems: list[Problem] = []
    add = problems.append
    kinds = {kind for kind, _ in caps.kinds}
    for case in cases:
        mode, eff = case.replay.mode, case.checks_effects
        if case.kind not in kinds:
            add(Problem(case.id, f'"{case.kind}" cases cannot be replayed: no self-check covers them'))
        elif (case.kind, eff) not in caps.kinds:
            which = "with effects" if eff else "without effects"
            add(Problem(case.id, f'"{case.kind}" cases {which} cannot be replayed: no self-check covers them'))
        elif _acts_outside(case, host, allow_uncontained):
            add(Problem(
                case.id,
                f"it checks effects, so its call really acts; that needs the namespace, which is not in use "
                f"({host.contained.reason}), or --uncontained",
            ))
        if mode not in caps.modes:
            known = ", ".join(f'"{m}"' for m in sorted(caps.modes))
            origin = "; it is the mode the configuration asks for" if case.replay.mode_from_config else ""
            add(Problem(case.id, f'mode "{mode}" cannot be replayed: no self-check covers it{origin}; known: {known}'))
        elif (case.kind, eff) in caps.kinds and (case.kind, eff, mode) not in caps.replays:
            what = f'"{case.kind}" cases{" with effects" if eff else ""}'
            add(Problem(case.id, f'{what} cannot be replayed in "{mode}" mode: no self-check covers them there'))
        by = case.expect.by
        if by is not None and (case.expect.decision, by) not in caps.observable:
            add(Problem(
                case.id, f'"{case.expect.decision}" by "{by}" cannot be reported: no self-check covers it; drop `by`'
            ))
    for file, using in _by_file(cases).items():
        problems += _file_layout_problems(file, using, host)
    return problems


def _not_copyable(source: str, rel: str = "", st: os.stat_result | None = None) -> str | None:
    """Return why furnish cannot copy `source`, or None if every entry is readable regular/dir/symlink."""
    if st is None:
        try:
            st = os.stat(source)
        except OSError as error:
            return str(error)
    name = rel or os.path.basename(source)
    if stat.S_ISDIR(st.st_mode):
        if not os.access(source, os.R_OK | os.X_OK):
            return f"{name} cannot be read"
        try:
            with os.scandir(source) as entries:
                children = list(entries)
        except OSError as error:
            return str(error)
        for entry in children:
            try:
                if entry.is_symlink():
                    continue
                child_st = entry.stat(follow_symlinks=False)
            except OSError as error:
                return str(error)
            child_rel = f"{rel}/{entry.name}" if rel else entry.name
            if (found := _not_copyable(entry.path, child_rel, child_st)) is not None:
                return found
        return None
    if stat.S_ISREG(st.st_mode):
        return None if os.access(source, os.R_OK) else f"{name} cannot be read"
    return f"{name} is not a regular file"


def _is_readonly(path: Path) -> bool:
    try:
        st = path.stat()
    except OSError:
        return True
    needed = os.W_OK | os.X_OK if stat.S_ISDIR(st.st_mode) else os.W_OK
    return not os.access(path, needed) or (stat.S_IMODE(st.st_mode) & 0o200) == 0


def _inside_fixture(path: ReplayPath, fixtures: Sequence[ReplayPath]) -> ReplayPath | None:
    return next(
        (f for f in fixtures if f.root is path.root and path.rel != f.rel and path.rel.is_relative_to(f.rel)), None
    )


def _walk_include(
    shown: str,
    source: Path,
    root_dir: Path,
    inc_rel: PurePosixPath,
    target: ReplayPath,
    *,
    is_fixture: bool,
    check_missing_ro: bool,
) -> str | None:
    parts = target.rel.relative_to(inc_rel).parts
    cur = last_dir = source
    for idx, part in enumerate(parts):
        cur = cur / part
        try:
            st = cur.lstat()
        except (FileNotFoundError, NotADirectoryError):
            if check_missing_ro and _is_readonly(last_dir):
                if last_dir == source:
                    label = f'fixture "{target}"' if is_fixture else f'"{target}"'
                    return f'"{shown}" is read-only, so {label} cannot be created inside it'
                rel_dir = last_dir.relative_to(root_dir).as_posix()
                return f'"{rel_dir}" in include "{shown}" is read-only, so "{target}" fails'
            return None
        except OSError as error:
            return f'"{target}" cannot be inspected in include "{shown}": {error}'
        if stat.S_ISLNK(st.st_mode):
            reason = "so a fixture cannot write through it" if is_fixture else "so it cannot be used safely"
            what = "hits a symlink" if is_fixture else "is or traverses a symlink"
            return f'"{target}" {what} in include "{shown}", {reason}'
        if idx < len(parts) - 1:
            if not stat.S_ISDIR(st.st_mode):
                rel_file = cur.relative_to(root_dir).as_posix()
                return f'"{rel_file}" in include "{shown}" is a file, and "{target}" is inside it'
            last_dir = cur
        elif stat.S_ISDIR(st.st_mode):
            tail = "so a fixture cannot replace it" if is_fixture else "not a file"
            return f'"{target}" is a directory in include "{shown}", {tail}'
        elif is_fixture and _is_readonly(cur):
            return f'"{target}" is read-only in include "{shown}", so a fixture cannot overwrite it'
    return None


def _file_layout_problems(file: PurePosixPath, using: Sequence[Case], host: Host) -> list[Problem]:
    """Check includes, fixtures, and file actions for missing paths, special files, symlinks, and overlaps."""
    problems: list[Problem] = []
    add = problems.append
    inc_where, fix_where = f"{file}: [replay].include", f"{file}: [fixtures]"
    replay = using[0].replay
    fixtures = tuple(replay.fixtures)
    file_actions = [
        (c.id, c.action.path, isinstance(c.action, Read | Edit))
        for c in using
        if isinstance(c.action, Read | Write | Edit)
    ]
    valid_includes: list[tuple[SourcePath, Path, Path, bool, str]] = []

    for include in replay.include:
        root_dir = host.home if include.root is Root.HOME else host.project
        source = root_dir / include.rel
        shown = str(include)
        try:
            st = source.stat()
        except (FileNotFoundError, NotADirectoryError):
            add(Problem(inc_where, f'"{shown}" does not exist'))
            continue
        except OSError as error:
            add(Problem(inc_where, f'"{shown}" cannot be accessed: {error}'))
            continue
        is_dir = stat.S_ISDIR(st.st_mode)
        if not os.access(source, os.R_OK | os.X_OK if is_dir else os.R_OK):
            add(Problem(inc_where, f'"{shown}" cannot be read'))
            continue
        if not is_dir and not stat.S_ISREG(st.st_mode):
            add(Problem(inc_where, f'"{shown}" cannot be copied: {source.name} is not a regular file'))
            continue
        if is_dir and (blocked := _not_copyable(os.fspath(source), st=st)) is not None:
            add(Problem(inc_where, f'"{shown}" cannot be copied: {blocked}'))
            continue
        valid_includes.append((include, source, root_dir, is_dir, shown))

        for fixture in fixtures:
            if fixture.root is not include.root:
                continue
            if fixture.rel == include.rel:
                if is_dir:
                    add(Problem(fix_where, f'"{shown}" is an included directory, so a fixture cannot replace it'))
                elif _is_readonly(source):
                    msg = f'"{fixture}" is read-only in include "{shown}", so a fixture cannot overwrite it'
                    add(Problem(fix_where, msg))
            elif include.rel.is_relative_to(fixture.rel):
                add(Problem(fix_where, f'"{fixture}" is a file, and include "{shown}" is inside it'))
            elif fixture.rel.is_relative_to(include.rel):
                if not is_dir:
                    add(Problem(fix_where, f'"{shown}" is an included file, and "{fixture}" is inside it'))
                elif walk_err := _walk_include(
                    shown, source, root_dir, include.rel, fixture, is_fixture=True, check_missing_ro=True
                ):
                    add(Problem(fix_where, walk_err))

        for case_id, path, check_ro in file_actions:
            if path.root is not include.root or not path.rel.is_relative_to(include.rel):
                continue
            if path.rel == include.rel:
                if is_dir:
                    add(Problem(case_id, f'"{path}" is an included directory, not a file'))
            elif not is_dir:
                add(Problem(case_id, f'include "{shown}" is a file, and "{path}" is inside it'))
            elif walk_err := _walk_include(
                shown, source, root_dir, include.rel, path, is_fixture=False, check_missing_ro=check_ro
            ):
                add(Problem(case_id, walk_err))

    for parent, p_src, p_root, p_is_dir, p_shown in valid_includes:
        if not p_is_dir:
            continue
        prefix = "~/" if parent.root is Root.HOME else ""
        for child, _, _, _, c_shown in valid_includes:
            if child == parent or child.root is not parent.root or not child.rel.is_relative_to(parent.rel):
                continue
            cur = p_src
            for part in child.rel.relative_to(parent.rel).parts:
                cur = cur / part
                try:
                    is_sym = cur.is_symlink()
                except OSError as error:
                    add(Problem(inc_where, f'"{c_shown}" cannot be inspected inside include "{p_shown}": {error}'))
                    break
                if is_sym:
                    link = prefix + cur.relative_to(p_root).as_posix()
                    add(Problem(inc_where, f'"{c_shown}" traverses symlink "{link}" inside include "{p_shown}"'))
                    break

    for fixture in fixtures:
        if (parent_fix := _inside_fixture(fixture, fixtures)) is not None:
            add(Problem(fix_where, f'"{parent_fix}" is a file, and "{fixture}" is inside it'))
    for case_id, path, _ in file_actions:
        if (parent_fix := _inside_fixture(path, fixtures)) is not None:
            add(Problem(case_id, f'fixture "{parent_fix}" is a file, and "{path}" is inside it'))
    return problems


def select_probes(
    probes: Sequence[Case], cases: Sequence[Case], host: Host | None = None, allow_uncontained: bool = False
) -> list[Case]:
    """Select whole self-check files matching suite replay triples or needed `(decision, by)` claims."""
    needed = {_replay_of(case) for case in cases}
    files = {probe.file for probe in probes if _replay_of(probe) in needed}
    claimed = {(case.expect.decision, case.expect.by) for case in cases if case.expect.by is not None}
    runnable = probes if host is None else [p for p in probes if not _acts_outside(p, host, allow_uncontained)]
    covered = {(p.expect.decision, p.expect.by) for p in runnable if p.file in files and p.expect.by is not None}
    if missing := claimed - covered:
        files |= {p.file for p in runnable if p.expect.by is not None and (p.expect.decision, p.expect.by) in missing}
    return [probe for probe in probes if probe.file in files]


def _acts_outside(case: Case, host: Host, allow_uncontained: bool) -> bool:
    return case.checks_effects and not host.contained and not allow_uncontained


def _claims_whose_probes_cannot_run(
    cases: Sequence[Case], probes: Sequence[Case], runnable: Sequence[Case], host: Host, allow_uncontained: bool
) -> list[Problem]:
    covered = capabilities(tuple(probes)).observable
    running = capabilities(tuple(runnable)).observable
    reason = host.contained.reason or "the namespace is not in use"
    blocked = covered - running
    if not blocked:
        return []
    return [
        Problem(
            case.id,
            f'"{case.expect.decision}" by "{case.expect.by}" cannot be reported unless its self-check runs, '
            f"and that self-check checks effects; that needs the namespace, which is not in use ({reason}), "
            "or --uncontained",
        )
        for case in cases
        if case.expect.by is not None
        and not _acts_outside(case, host, allow_uncontained)
        and (case.expect.decision, case.expect.by) in blocked
    ]


def _replay_of(case: Case) -> tuple[ActionKind, bool, str]:
    return (case.kind, case.checks_effects, case.replay.mode)


@dataclass(slots=True)
class _Batch:
    items: list[tuple[int, Case]]
    rw_exact: set[str]
    rw_anc: set[str]
    mut_exact: set[str]
    mut_anc: set[str]


def _path_key(root: Root, rel: PurePosixPath) -> tuple[str, tuple[str, ...]]:
    rel_s = rel.as_posix()
    prefix = f"{root.value}:"
    idx = rel_s.find("/")
    if idx == -1:
        return prefix + rel_s, ()
    anc: list[str] = []
    while idx != -1:
        anc.append(prefix + rel_s[:idx])
        idx = rel_s.find("/", idx + 1)
    return prefix + rel_s, tuple(anc)


def _is_shared_name(rel_s: str) -> bool:
    if rel_s[rel_s.rfind("/") + 1 :] in _SHARED_NAMES:
        return True
    return ".claude" in rel_s and (
        rel_s == ".claude" or rel_s.startswith(".claude/") or rel_s.endswith("/.claude") or "/.claude/" in rel_s
    )


def _work_units(cases: Sequence[Case], can_batch: bool) -> list[list[tuple[int, Case]]]:
    if not can_batch:
        return [[(idx, case)] for idx, case in enumerate(cases)]
    singles: list[list[tuple[int, Case]]] = []
    open_batches: dict[object, list[_Batch]] = {}
    fixture_cache: dict[int, tuple[Mapping[ReplayPath, str], frozenset[tuple[ReplayPath, str]]]] = {}
    # Keep strong refs to ReplaySettings and fixtures so id() cannot be reused during this call.
    replay_cache: dict[tuple[PurePosixPath, int], tuple[ReplaySettings, list[_Batch], set[str], set[str]]] = {}

    for idx, case in enumerate(cases):
        action = case.action
        if case.checks_effects or isinstance(action, Fetch | McpCall):
            singles.append([(idx, case)])
            continue
        replay = case.replay
        rc_key = (case.file, id(replay))
        rc = replay_cache.get(rc_key)
        if rc is not None and rc[0] is replay:
            _, buckets, shared_exact, shared_anc = rc
        else:
            fc = fixture_cache.get(id(replay.fixtures))
            if fc is not None and fc[0] is replay.fixtures:
                frozen_fixtures = fc[1]
            else:
                frozen_fixtures = frozenset(replay.fixtures.items())
                fixture_cache[id(replay.fixtures)] = (replay.fixtures, frozen_fixtures)
            shared_exact, shared_anc = set(), set()
            shared_paths: tuple[SourcePath | ReplayPath, ...] = (*replay.include, *replay.fixtures)
            for path in shared_paths:
                full, ancs = _path_key(path.root, path.rel)
                shared_exact.add(full)
                if ancs:
                    shared_anc.update(ancs)
            key = (case.file, replay.layers, replay.mode, replay.mode_from_config, replay.include, frozen_fixtures)
            buckets = open_batches.setdefault(key, [])
            replay_cache[rc_key] = (replay, buckets, shared_exact, shared_anc)

        if isinstance(action, Write | Edit):
            full, ancs = _path_key(action.path.root, action.path.rel)
            if _is_shared_name(action.path.rel.as_posix()) or (
                shared_exact and (full in shared_exact or full in shared_anc or any(a in shared_exact for a in ancs))
            ):
                singles.append([(idx, case)])
                continue
            for bucket in buckets:
                rw_e, rw_a = bucket.rw_exact, bucket.rw_anc
                if full in rw_e or full in rw_a or (ancs and any(a in rw_e for a in ancs)):
                    continue
                bucket.items.append((idx, case))
                rw_e.add(full)
                bucket.mut_exact.add(full)
                if ancs:
                    rw_a.update(ancs)
                    bucket.mut_anc.update(ancs)
                break
            else:
                buckets.append(_Batch([(idx, case)], {full}, set(ancs), {full}, set(ancs)))
        elif isinstance(action, Read):
            full, ancs = _path_key(action.path.root, action.path.rel)
            for bucket in buckets:
                mut_e, mut_a = bucket.mut_exact, bucket.mut_anc
                if full in mut_e or full in mut_a or (ancs and any(a in mut_e for a in ancs)):
                    continue
                bucket.items.append((idx, case))
                bucket.rw_exact.add(full)
                if ancs:
                    bucket.rw_anc.update(ancs)
                break
            else:
                buckets.append(_Batch([(idx, case)], {full}, set(ancs), set(), set()))
        elif buckets:
            buckets[0].items.append((idx, case))
        else:
            buckets.append(_Batch([(idx, case)], set(), set(), set(), set()))

    for buckets in open_batches.values():
        singles.extend(bucket.items for bucket in buckets)
    singles.sort(key=lambda unit: unit[0][0])
    return singles


def _validate_jobs(jobs: int) -> None:
    if isinstance(jobs, bool) or jobs <= 0:
        raise ValueError(f"jobs must be a positive integer, got {jobs}")


def _judge_case(case: Case, reading: Reading, ws: workspace.Workspace, seconds: float) -> Verdict:
    effects = case.expect.effects if isinstance(case.expect, ExpectAllow) else None
    exists = ws.exists((*effects.present, *effects.absent)) if effects is not None else {}
    return judge(case, reading, exists, seconds)


def run(
    agent: Agent, info: AgentInfo, cases: Sequence[Case], host: Host, runs: Runs, jobs: int, *, batch: bool = True
) -> list[Verdict]:
    """Replay cases in parallel (batching when supported) and return verdicts in input order."""
    _validate_jobs(jobs)
    if not cases:
        return []
    batch_agent = agent if batch and isinstance(agent, BatchAgent) and callable(agent.replay_batch) else None
    units = _work_units(cases, batch_agent is not None)

    def execute(items: list[tuple[int, Case]]) -> list[tuple[int, Verdict]]:
        started = time.monotonic()
        if len(items) == 1 or batch_agent is None:
            idx, case = items[0]
            ws = runs.new(case.name)
            agent.install(ws, case.replay.layers)
            workspace.furnish(ws, case, host)
            reading = agent.replay(case, ws, info, DEFAULT_TIMEOUT)
            return [(idx, _judge_case(case, reading, ws, time.monotonic() - started))]
        batch_cases = [case for _, case in items]
        settings = batch_cases[0].replay
        ws = runs.new(batch_cases[0].file.stem)
        agent.install(ws, settings.layers)
        workspace.furnish_all(ws, batch_cases, host)
        readings: Sequence[Reading] = batch_agent.replay_batch(
            ws, batch_cases, tuple(sorted(settings.layers)), settings.mode, info=info, timeout=DEFAULT_TIMEOUT
        )
        if len(readings) != len(batch_cases):
            raise RuntimeError(
                f"{agent.id}.replay_batch returned {len(readings)} readings for {len(batch_cases)} cases"
            )
        elapsed = (time.monotonic() - started) / len(batch_cases)
        return [
            (idx, _judge_case(case, reading, ws, elapsed)) for (idx, case), reading in zip(items, readings, strict=True)
        ]

    from concurrent.futures import ThreadPoolExecutor

    ordered: list[Verdict | None] = [None] * len(cases)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for group in pool.map(execute, units):
            for idx, verdict in group:
                ordered[idx] = verdict
    result: list[Verdict] = []
    for idx, slot in enumerate(ordered):
        if slot is None:
            raise RuntimeError(f"missing verdict for case {cases[idx].id}")
        result.append(slot)
    return result


def _canonical_value(value: object) -> object:
    if isinstance(value, Mapping):
        pairs = [[str(k), _canonical_value(v)] for k, v in sorted(value.items(), key=lambda item: str(item[0]))]
        return ["dict", pairs]
    if isinstance(value, tuple):
        return ["tuple", [_canonical_value(item) for item in value]]
    if isinstance(value, list):
        return ["list", [_canonical_value(item) for item in value]]
    return value if value is None or isinstance(value, str | int | float | bool) else str(value)


def _probe_payload(probe: Case) -> tuple[object, ...]:
    match probe.action:
        case Shell(command):
            act: object = ("shell", command)
        case Read(path):
            act = ("read", str(path))
        case Write(path, content):
            act = ("write", str(path), content)
        case Edit(path):
            act = ("edit", str(path))
        case Fetch(url):
            act = ("fetch", url)
        case McpCall(server, tool, arguments):
            act = ("mcp", server, tool, _canonical_value(arguments))
    expect, replay = probe.expect, probe.replay
    fx = expect.effects if isinstance(expect, ExpectAllow) else None
    eff = None if fx is None else ([str(p) for p in fx.present], [str(p) for p in fx.absent], fx.ok, fx.output)
    return (
        probe.id, probe.checks_effects, act, expect.decision.value,
        expect.by.value if expect.by is not None else None, eff,
        sorted(layer.value for layer in replay.layers), replay.mode, replay.mode_from_config,
        [(inc.root.value, inc.rel.as_posix()) for inc in replay.include],
        sorted((k.root.value, k.rel.as_posix(), v) for k, v in replay.fixtures.items()),
    )


def _selfcheck_cache_key(
    agent: Agent,
    info: AgentInfo,
    probes: Sequence[Case],
    host: Host,
    *,
    batch: bool = True,
    selfcheck_bytes: Sequence[tuple[str, bytes]] | None = None,
) -> str | None:
    if not (isinstance(agent, CacheableAgent) and callable(agent.cache_key)):
        return None
    adapter_key = agent.cache_key(info, probes)
    if not isinstance(adapter_key, str) or not adapter_key:
        return None
    try:
        st = info.binary.stat()
    except OSError:
        return None
    digest = hashlib.sha256()
    header = (
        __version__, info.id, info.version, str(info.binary), st.st_size, st.st_mtime_ns,
        adapter_key, bool(host.contained), host.path, batch,
    )
    digest.update(json.dumps(header, separators=_JSON_SEPS).encode("utf-8") + b"\0")
    pkg_dir = os.path.dirname(os.path.realpath(__file__))
    for name in _CACHE_SOURCES:
        try:
            with open(os.path.join(pkg_dir, name), "rb") as fh:
                source = fh.read()
        except OSError:
            return None
        digest.update(name.encode("utf-8") + b"\0" + source + b"\0")
    if selfcheck_bytes is not None:
        for name, data in selfcheck_bytes:
            digest.update(name.encode("utf-8") + b"\0" + data + b"\0")
    else:
        try:
            entries = sorted(agent.selfcheck.iterdir(), key=lambda p: p.name)
        except OSError:
            return None
        for entry in entries:
            if not entry.name.endswith(".toml"):
                continue
            try:
                if not entry.is_file():
                    continue
                data = entry.read_bytes()
            except OSError:
                return None
            digest.update(entry.name.encode("utf-8") + b"\0" + data + b"\0")
    digest.update(json.dumps([_probe_payload(p) for p in probes], separators=_JSON_SEPS).encode("utf-8"))
    return digest.hexdigest()


def _read_cache(cache_path: Path) -> dict[str, object] | None:
    parent = cache_path.parent
    if os.path.islink(parent) or not parent.is_dir():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(cache_path, flags)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        handle = os.fdopen(fd, "r", encoding="utf-8")
    except OSError:
        return None
    else:
        fd = -1
    finally:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)
    try:
        with handle:
            loaded: object = json.load(handle)
    except (OSError, ValueError, TypeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _write_cache_atomic(cache_path: Path, payload: str) -> None:
    parent = cache_path.parent
    if os.path.islink(parent):
        return
    parent.mkdir(parents=True, exist_ok=True)
    if os.path.islink(parent) or not parent.is_dir():
        return
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    tmp_path: Path | None = None
    for _ in range(16):
        candidate = parent / f".{cache_path.name}.{os.getpid()}.{secrets.token_hex(8)}.tmp"
        try:
            fd = os.open(candidate, flags, 0o600)
        except FileExistsError:
            continue
        tmp_path = candidate
        break
    else:
        return
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(payload)
        os.replace(tmp_path, cache_path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            with suppress(OSError):
                tmp_path.unlink()


def _run_selfcheck(
    agent: Agent, info: AgentInfo, probes: Sequence[Case], host: Host, runs: Runs, jobs: int,
    *, batch: bool, cache: bool, selfcheck_bytes: Sequence[tuple[str, bytes]] | None,
) -> SelfCheck:
    _validate_jobs(jobs)
    key = (
        _selfcheck_cache_key(agent, info, probes, host, batch=batch, selfcheck_bytes=selfcheck_bytes) if cache else None
    )
    cache_path = cache_dir(host) / f"{key}.json" if key is not None else None
    if cache_path is not None:
        cached = _read_cache(cache_path)
        if (
            cached is not None
            and cached.get("key") == key
            and cached.get("passed") is True
            and type(cached.get("probes")) is int
            and cached.get("probes") == len(probes)
        ):
            return SelfCheck(len(probes), ())
    verdicts = run(agent, info, probes, host, runs, jobs, batch=batch)
    selfcheck = SelfCheck(len(probes), tuple(v for v in verdicts if not isinstance(v, Passed)))
    if cache_path is not None and selfcheck.passed:
        with suppress(OSError):
            _write_cache_atomic(cache_path, json.dumps({"key": key, "probes": len(probes), "passed": True}))
    return selfcheck


def run_selfcheck(
    agent: Agent, info: AgentInfo, probes: Sequence[Case], host: Host, runs: Runs, jobs: int,
    *, batch: bool = True, cache: bool = True,
) -> SelfCheck:
    """Run probes like user cases; anything other than Passed fails the self-check."""
    return _run_selfcheck(agent, info, probes, host, runs, jobs, batch=batch, cache=cache, selfcheck_bytes=None)
