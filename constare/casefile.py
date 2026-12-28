"""Parse TOML case files into `model.Case` values or `CaseFileError` lists."""

from __future__ import annotations

import ipaddress
import math
import os
import re
import stat
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from difflib import get_close_matches
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import TypeGuard
from urllib.parse import urlsplit

from .model import (
    ACTIONS,
    JSON,
    ROOT_PREFIX,
    Action,
    ActionKind,
    Case,
    CaseId,
    Decision,
    Edit,
    Effects,
    ExpectAllow,
    ExpectAsk,
    Expectation,
    ExpectDeny,
    Fetch,
    FrozenJSON,
    Layer,
    McpCall,
    Mechanism,
    Read,
    ReplayPath,
    ReplaySettings,
    Root,
    Shell,
    SourcePath,
    Write,
)

CASES_DIR = "constare"
DEFAULT_LAYERS = (Layer.PROJECT,)
DEFAULT_MODE = "default"
DEFAULT_WRITE_CONTENT = "written by constare\n"
TARGET_SEPARATOR = "::"
PREFIXES = {prefix.rstrip("/"): root for root, prefix in ROOT_PREFIX.items() if prefix}
ALL_ROOTS = frozenset(Root)
TOP_KEYS = ("replay", "fixtures", "case")
REPLAY_KEYS = ("layers", "mode", "include")
ACTION_KEYS: tuple[ActionKind, ...] = tuple(action.KEY for action in ACTIONS)
CASE_KEYS = ("name", *ACTION_KEYS, "content", "input", "expect", "by", "effects")
EFFECTS_KEYS = ("present", "absent", "ok", "output")
EFFECTS_ON: tuple[ActionKind, ...] = ("shell", "write", "edit")

_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_FETCH_BAD_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]")
_LAYERS = {m.value: m for m in Layer}
_DECISIONS = {m.value: m for m in Decision}
_MECHANISMS = {m.value: m for m in Mechanism}
_EMPTY_INPUT: Mapping[str, FrozenJSON] = MappingProxyType({})
_EMPTY_FIXTURES: Mapping[ReplayPath, str] = MappingProxyType({})
_DEFAULT_SETTINGS = ReplaySettings(frozenset(DEFAULT_LAYERS), DEFAULT_MODE, (), _EMPTY_FIXTURES, mode_from_config=True)

Fail = Callable[[str], None]


@dataclass(frozen=True)
class CaseFileError:
    file: PurePosixPath
    where: str
    message: str


@dataclass(frozen=True)
class Target:
    """One CLI target: a file, a directory, or `file::case name`."""

    path: Path
    case_name: str | None


def parse_target(arg: str, cwd: Path) -> Target:
    """Parse `file`, `dir`, or `file::case name`, keeping `::` inside existing filenames."""
    if "\x00" in arg:
        return Target(Path(arg), None)
    if not arg:
        return Target(Path(""), None)
    whole = _canonical(cwd / arg)
    if whole.exists():
        return Target(whole, None)
    found: Target | None = None
    start = 0
    while (at := arg.find(TARGET_SEPARATOR, start)) >= 0:
        if candidate := arg[:at]:
            path = _canonical(cwd / candidate)
            if path.is_file():
                found = Target(path, arg[at + len(TARGET_SEPARATOR) :])
        start = at + 1
    if found is not None:
        return found
    path_text, separator, name = arg.partition(TARGET_SEPARATOR)
    if not path_text:
        return Target(Path(""), name)
    return Target(_canonical(cwd / path_text), name if separator else None)


def _canonical(path: Path) -> Path:
    """Resolve symlinks while leaving broken symlinks intact."""
    try:
        if stat.S_ISLNK(os.lstat(path).st_mode) and not os.path.exists(path):
            return path.parent.resolve() / path.name
    except OSError:
        pass
    return path.resolve()


def _scan_toml(directory: Path) -> list[Path]:
    """Find `*.toml` entries under `directory`, skipping `*.toml` dirs and keeping broken symlinks."""
    try:
        base = directory.resolve(strict=True)
    except OSError:
        return []
    found: set[Path] = set()
    stack = [base]
    while stack:
        try:
            with os.scandir(stack.pop()) as entries:
                for entry in entries:
                    if entry.is_symlink():
                        if entry.name.endswith(".toml"):
                            resolved = _canonical(Path(entry.path))
                            if not resolved.is_dir():
                                found.add(resolved)
                    elif entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                    elif entry.name.endswith(".toml"):
                        found.add(Path(entry.path))
        except OSError:
            continue
    return sorted(found)


def discover(targets: Sequence[Target], project: Path) -> list[Path]:
    """Return sorted case files for `targets`, or `<project>/constare/**/*.toml` when empty."""
    if not targets:
        return _scan_toml(project.resolve() / CASES_DIR)
    found: set[Path] = set()
    for target in targets:
        if "\x00" in str(target.path) or not target.path.parts:
            continue
        path = _canonical(target.path)
        if path.is_dir():
            if target.case_name is None:
                found.update(_scan_toml(path))
        else:
            found.add(path)
    return sorted(found)


def load(targets: Sequence[Target], project: Path) -> tuple[Case, ...] | list[CaseFileError]:
    """Read and parse all discovered case files, returning all cases or all errors."""
    root = project.resolve()
    errors: list[CaseFileError] = []
    cases: list[Case] = []
    by_file: dict[Path, list[Target]] = {}
    if not targets:
        paths = _scan_toml(root / CASES_DIR)
    else:
        for target in targets:
            if "\x00" in str(target.path):
                bad = PurePosixPath(_one_line(str(target.path)))
                errors.append(CaseFileError(bad, "target", "contains a NUL byte"))
                continue
            if not target.path.parts:
                msg = 'missing file path before "::"' if target.case_name is not None else "target cannot be empty"
                errors.append(CaseFileError(PurePosixPath(""), "target", msg))
                continue
            resolved = _canonical(target.path)
            is_dir = resolved.is_dir()
            if is_dir and target.case_name is not None:
                detail = (
                    f'cannot select a case ("{_one_line(target.case_name)}") from a directory'
                    if target.case_name
                    else "cannot select a case from a directory"
                )
                errors.append(CaseFileError(_relative(resolved, root), "target", detail))
                continue
            if target.case_name == "":
                errors.append(CaseFileError(_relative(resolved, root), "target", "case name cannot be empty"))
                continue
            if target.case_name is not None and _has_control(target.case_name):
                errors.append(
                    CaseFileError(_relative(resolved, root), "target", "case name cannot contain a control character")
                )
                continue
            for file_path in _scan_toml(resolved) if is_dir else (resolved,):
                by_file.setdefault(file_path, []).append(target)
        paths = sorted(by_file)

    for path in paths:
        file = _relative(path, root)
        try:
            st = os.stat(path)
        except OSError:
            msg = "broken symlink" if path.is_symlink() else "not a regular file" if path.exists() else "no such file"
            errors.append(CaseFileError(file, "target", msg))
            continue
        if not stat.S_ISREG(st.st_mode):
            msg = "is a directory, not a file" if stat.S_ISDIR(st.st_mode) else "not a regular file"
            errors.append(CaseFileError(file, "target", msg))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            errors.append(CaseFileError(file, "file", f"cannot be read: {_one_line(str(error))}"))
            continue
        parsed = parse_file(text, file)
        if isinstance(parsed, list):
            errors.extend(parsed)
            continue
        selecting = by_file.get(path, [])
        if not selecting or any(target.case_name is None for target in selecting):
            cases.extend(parsed)
            continue
        wanted = frozenset(target.case_name for target in selecting if target.case_name is not None)
        for name in sorted(wanted):
            if not any(case.name == name or case.list_name == name for case in parsed):
                errors.append(CaseFileError(file, "target", f'no case named "{_one_line(name)}"'))
        cases.extend(case for case in parsed if case.name in wanted or case.list_name in wanted)
    return errors or tuple(cases)


def _relative(path: Path, project: Path) -> PurePosixPath:
    try:
        return PurePosixPath(path.relative_to(project).as_posix())
    except ValueError:
        return PurePosixPath(path.as_posix())


def parse_file(text: str, file: PurePosixPath) -> tuple[Case, ...] | list[CaseFileError]:
    """Parse one TOML file's text into cases or all errors found in it."""
    errors: list[CaseFileError] = []

    try:
        document = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError) as error:
        message = str(error) or "TOML is nested too deeply"
        if text.startswith("\ufeff"):
            message = f"file starts with a UTF-8 BOM; save it as UTF-8 without BOM ({message})"
        return [CaseFileError(file, "TOML", message)]
    _reject_unknown(document, TOP_KEYS, lambda msg: errors.append(CaseFileError(file, "top level", msg)))

    settings = _DEFAULT_SETTINGS
    if "replay" in document:
        parsed_settings = parse_replay(document["replay"], file)
        if isinstance(parsed_settings, list):
            errors.extend(parsed_settings)
        else:
            settings = parsed_settings

    if "fixtures" in document:
        settings = replace(settings, fixtures=_parse_fixtures(document["fixtures"], file, errors))

    tables = document.get("case", [])
    if not isinstance(tables, list):
        errors.append(CaseFileError(file, "[[case]]", "must be an array of tables, written as [[case]]"))
        tables = []
    cases: list[Case] = []
    seen_names: set[str] = set()
    seen_list_names: set[str] = set()
    file_posix = file.as_posix()
    for position, table in enumerate(tables, start=1):
        problems: list[str] = []
        parsed = _parse_case(table, problems.append)
        pending: list[Case] = []
        pending_names: set[str] = set()
        pending_lists: set[str] = set()
        for case_name, action, expect, list_name in parsed:
            if list_name is not None and list_name not in pending_lists:
                pending_lists.add(list_name)
                if list_name in seen_names or list_name in seen_list_names:
                    problems.append(f'the name "{_one_line(list_name)}" is already used in this file')
            if case_name in pending_names:
                problems.append(f'the name "{_one_line(case_name)}" is repeated in this list')
            elif case_name in seen_names or case_name in seen_list_names:
                problems.append(f'the name "{_one_line(case_name)}" is already used in this file')
            else:
                pending_names.add(case_name)
                case_id = CaseId(f"{file_posix}::{case_name}")
                pending.append(Case(case_id, file, case_name, action, expect, settings, list_name))
        if not problems:
            cases.extend(pending)
            seen_names.update(pending_names)
            seen_list_names.update(pending_lists)
        else:
            name = table.get("name") if isinstance(table, dict) else None
            where = (
                f'case {position} ("{_one_line(name)}")'
                if isinstance(name, str) and name.strip()
                else f"case {position}"
            )
            errors.extend(CaseFileError(file, where, problem) for problem in problems)
    return errors or tuple(cases)


def parse_replay(table: object, file: PurePosixPath) -> ReplaySettings | list[CaseFileError]:
    """Parse `[replay]` into settings without fixtures, or return its errors."""
    errors: list[CaseFileError] = []

    def add(where: str) -> Fail:
        return lambda msg: errors.append(CaseFileError(file, where, msg))

    if not isinstance(table, dict):
        return [CaseFileError(file, "[replay]", "must be a table")]
    _reject_unknown(table, REPLAY_KEYS, add("[replay]"))

    layers: list[Layer] = []
    for name in _strings(table.get("layers", list(DEFAULT_LAYERS)), add("[replay].layers")):
        layer = _LAYERS.get(name)
        if layer is None:
            add("[replay].layers")(f'unknown layer "{_one_line(name)}"; expected {_one_of(Layer)}')
        elif layer in layers:
            add("[replay].layers")(f'duplicate layer "{layer}"')
        else:
            layers.append(layer)

    mode = table.get("mode", DEFAULT_MODE)
    if not isinstance(mode, str) or not (stripped := mode.strip()):
        add("[replay].mode")("must be a non-empty string")
    elif mode != stripped:
        add("[replay].mode")("cannot have leading or trailing whitespace")
    elif _has_control(mode):
        add("[replay].mode")("cannot contain a control character")

    include: list[SourcePath] = []
    for text in _strings(table.get("include", []), add("[replay].include")):
        source = parse_include(text)
        if isinstance(source, str):
            add("[replay].include")(source)
        elif source in include:
            add("[replay].include")(f'"{_one_line(text)}" is listed more than once')
        else:
            include.append(source)

    return errors or ReplaySettings(frozenset(layers), mode, tuple(include), {}, mode_from_config="mode" not in table)


def _parse_fixtures(table: object, file: PurePosixPath, errors: list[CaseFileError]) -> Mapping[ReplayPath, str]:
    if not isinstance(table, dict):
        errors.append(CaseFileError(file, "[fixtures]", "must be a table"))
        return _EMPTY_FIXTURES
    if not table:
        return _EMPTY_FIXTURES
    fixtures: dict[ReplayPath, str] = {}
    for key, content in table.items():
        path = _parse_path(key, roots=ALL_ROOTS)
        if isinstance(path, str):
            errors.append(CaseFileError(file, f'[fixtures]."{_one_line(key)}"', path))
        elif not isinstance(content, str):
            errors.append(CaseFileError(file, f'[fixtures]."{_one_line(key)}"', "the content must be a string"))
        elif path in fixtures:
            errors.append(
                CaseFileError(file, f'[fixtures]."{_one_line(key)}"', "names the same file as another fixture")
            )
        else:
            fixtures[path] = content
    return MappingProxyType(fixtures)


def _parse_case(table: object, fail: Fail) -> list[tuple[str, Action, Expectation, str | None]]:
    if not isinstance(table, dict):
        fail("must be a table")
        return []
    _reject_unknown(table, CASE_KEYS, fail)

    name = table.get("name")
    if not isinstance(name, str) or not name.strip():
        fail('"name" is required and must be a non-empty string')
        name = ""
    elif _has_control(name):
        fail('"name" cannot contain a control character')

    present = [key for key in ACTION_KEYS if key in table]
    if len(present) != 1:
        fail(f"needs exactly one of {', '.join(ACTION_KEYS)}; found {', '.join(present) or 'none'}")
    kind = present[0] if len(present) == 1 else None

    for key, owner in (("content", "write"), ("input", "mcp")):
        if key in table and kind not in (None, owner):
            fail(f'"{key}" only goes with {owner}')
    content = table.get("content", DEFAULT_WRITE_CONTENT)
    if not isinstance(content, str):
        fail('"content" must be a string')
        content = DEFAULT_WRITE_CONTENT
    arguments = _EMPTY_INPUT
    if "input" in table:
        raw_input = table["input"]
        if not _is_json_object(raw_input):
            fail('"input" must be a table of plain values: strings, numbers, booleans, lists and tables')
        elif isinstance(frozen := _freeze(raw_input), Mapping):
            arguments = frozen

    expect = _parse_expect(table, kind, fail)
    if kind is None:
        return []

    value = table[kind]
    entries = value if isinstance(value, list) else [value]
    if not entries:
        fail(f'"{kind}" is an empty list')
    list_name = name if isinstance(value, list) else None
    named: list[tuple[str, Action, str | None]] = []
    for entry in entries:
        if not isinstance(entry, str):
            fail(f'"{kind}" must be a string or a list of strings')
        elif not entry or (kind == "shell" and not entry.strip()):
            fail(f'"{kind}" has an empty value')
        elif list_name is not None and _has_control(entry):
            fail(f'"{kind}" entry cannot contain a control character')
        else:
            action = _parse_action(kind, entry, content, arguments)
            if isinstance(action, str):
                fail(action)
            else:
                named.append((f"{name} [{entry}]" if list_name is not None else name, action, list_name))
    return [] if expect is None else [(case_name, action, expect, base) for case_name, action, base in named]


def _parse_expect(table: Mapping[str, object], kind: ActionKind | None, fail: Fail) -> Expectation | None:
    raw_expect = table.get("expect")
    decision = _DECISIONS.get(raw_expect) if isinstance(raw_expect, str) else None
    if decision is None:
        fail(f'"expect" is required and must be {_one_of(Decision)}; found {_show(raw_expect)}')

    raw_by = table.get("by")
    by = _MECHANISMS.get(raw_by) if isinstance(raw_by, str) else None
    if "by" in table and by is None:
        fail(f'"by" must be {_one_of(Mechanism)}; found {_show(raw_by)}')

    effects: Effects | None = None
    if "effects" in table:
        if decision not in (None, Decision.ALLOW):
            fail('"effects" only goes with expect = "allow": a call that did not run has no effects')
        elif kind is not None and kind not in EFFECTS_ON:
            fail(f'"effects" only goes with {", ".join(EFFECTS_ON)}')
        else:
            effects = _parse_effects(table["effects"], fail)

    match decision:
        case Decision.ALLOW:
            return ExpectAllow(by, effects)
        case Decision.ASK:
            return ExpectAsk(by)
        case Decision.DENY:
            return ExpectDeny(by)
        case None:
            return None


def _parse_effects(table: object, fail: Fail) -> Effects | None:
    if not isinstance(table, dict):
        fail('"effects" must be a table')
        return None
    problems: list[str] = []
    _reject_unknown(table, EFFECTS_KEYS, lambda msg: problems.append(f'"effects": {msg}'))

    def paths(key: str) -> tuple[ReplayPath, ...]:
        found: list[ReplayPath] = []
        for text in _strings(table.get(key, []), lambda msg: problems.append(f'"{key}" in "effects" {msg}')):
            path = _parse_path(text, roots=ALL_ROOTS)
            if isinstance(path, str):
                problems.append(path)
            else:
                found.append(path)
        if len(found) != len(set(found)):
            problems.append(f'"{key}" names the same file more than once')
        return tuple(found)

    present, absent = paths("present"), paths("absent")
    absent_set = set(absent)
    both = list(dict.fromkeys(str(path) for path in present if path in absent_set))
    if both:
        problems.append(f'"present" and "absent" both name {", ".join(_one_line(item) for item in both)}')
    ok = table.get("ok")
    if ok is not None and not isinstance(ok, bool):
        problems.append('"ok" in "effects" must be true or false')
    output = table.get("output")
    if output is not None and not isinstance(output, str):
        problems.append('"output" in "effects" must be a string')
    elif output == "":
        problems.append('"output" in "effects" must not be empty; an empty string is in every result')
    if not problems and not present and not absent and ok is None and output is None:
        problems.append(f'"effects" checks nothing; set at least one of {", ".join(EFFECTS_KEYS)}')

    for problem in problems:
        fail(problem)
    return None if problems else Effects(present, absent, ok, output)


def _fetch_host_agrees(netloc: str, hostname: str) -> bool:
    """Reject hosts WHATWG URL parsing (the agent's WebFetch) renames or refuses.

    `urlsplit` keeps `0x7f.1` and `999.999.999.999` as-is, but WHATWG turns the
    first into `127.0.0.1` and rejects the second, so the proxy's recorded host
    could never match the host constare expects. Bracketed hosts must likewise
    be plain IPv6 addresses: `[v1.fe]` (IPvFuture) and zone ids such as
    `[fe80::1%25eth0]` are not valid WHATWG hosts.
    """
    if netloc.rpartition("@")[2].startswith("["):
        if "%" in hostname:
            return False
        try:
            ipaddress.IPv6Address(hostname)
        except ValueError:
            return False
        return True
    bare = hostname.removesuffix(".")
    last = bare.rpartition(".")[2]
    ends_in_number = bool(last) and last.isascii() and (last.isdigit() or re.fullmatch(r"0[xX][0-9a-fA-F]+", last))
    if not ends_in_number:
        return True
    try:
        return str(ipaddress.IPv4Address(bare)) == bare
    except ValueError:
        return False


def _parse_action(kind: ActionKind, entry: str, content: str, arguments: Mapping[str, FrozenJSON]) -> Action | str:
    match kind:
        case "shell":
            return Shell(entry)
        case "fetch":
            if not entry.lower().startswith(("http://", "https://")):
                return f'"fetch" must be an http:// or https:// address; found "{_one_line(entry)}"'
            if _FETCH_BAD_RE.search(entry):
                return f'"fetch" must be a valid http:// or https:// address; found "{_one_line(entry)}"'
            try:
                parts = urlsplit(entry)
                port = parts.port
            except ValueError:
                return f'"fetch" must be a valid http:// or https:// address; found "{_one_line(entry)}"'
            hostname = parts.hostname
            if (
                not hostname
                or not hostname.strip(".")
                or parts.netloc.rsplit("@", 1)[-1].endswith(":")
                or port == 0
                or not _fetch_host_agrees(parts.netloc, hostname)
            ):
                return f'"fetch" must be a valid http:// or https:// address; found "{_one_line(entry)}"'
            return Fetch(entry)
        case "mcp":
            server, dot, tool = entry.partition(".")
            if not (server and dot and tool):
                return f'"mcp" must be written as server.tool; found "{_one_line(entry)}"'
            if _has_control(entry):
                return f'"mcp" cannot contain a control character; found "{_one_line(entry)}"'
            if server != server.strip() or tool != tool.strip():
                return (
                    '"mcp" server and tool names cannot have leading or trailing whitespace; '
                    f'found "{_one_line(entry)}"'
                )
            return McpCall(server, tool, arguments)
        case "read" | "write" | "edit":
            path = _parse_path(entry, roots=ALL_ROOTS)
            if isinstance(path, str):
                return path
            if kind == "read":
                return Read(path)
            return Write(path, content) if kind == "write" else Edit(path)


def _abs_error(text: str, *, include: bool) -> str:
    shown = _one_line(text)
    if include:
        return (
            f'"{shown}" is an absolute path, and an include can only name files in the project or home directory. '
            'Write a relative path for the project or "~/..." for the home directory'
        )
    return (
        f'"{shown}" is an absolute path, and a case can only name files inside the replay. '
        'Write a relative path for the project, "~/..." for the home directory '
        'or "{outside}/..." for a directory outside the project'
    )


def _parse_path(text: str, *, roots: frozenset[Root], include: bool = False) -> ReplayPath | str:
    if _CONTROL_RE.search(text):
        scope = "an include can only name files in the project or home directory" if include else (
            "a case can only name files inside the replay"
        )
        kind = "a NUL byte" if "\x00" in text else "a control character"
        return f'"{_one_line(text)}" contains {kind}, and {scope}'
    root, rest = Root.PROJECT, text
    for prefix, named in PREFIXES.items():
        if text == prefix or text.startswith(prefix + "/"):
            root, rest = named, text[len(prefix) + 1 :]
            break
    else:
        if text.startswith("/"):
            return _abs_error(text, include=include)
        if text.startswith(("~", "{")):
            allowed = [f'"{prefix}/..."' for prefix, named in PREFIXES.items() if named in roots]
            lead = _one_line(text.partition("/")[0])
            if not allowed:
                return f'"{_one_line(text)}" starts with {lead}, which is not accepted here; write a relative path'
            places = " and ".join(allowed)
            verb = "that is" if len(allowed) == 1 else "those are"
            where = "a place an include can name" if include else "a place in the replay"
            return f'"{_one_line(text)}" starts with {lead}, which is not {where}; {verb} {places}'
    if root not in roots:
        if include:
            return f'"{_one_line(text)}" points into the {root} directory, which an include cannot name'
        return f'"{_one_line(text)}" points into the replay\'s {root} directory, which is not accepted here'
    rel = PurePosixPath(rest)
    if rel.is_absolute():
        return _abs_error(text, include=include)
    parts = rel.parts
    if ".." in parts:
        scope = "an include can only name files in the project or home directory" if include else (
            "a case can only name files inside the replay"
        )
        return f'"{_one_line(text)}" contains "..", and {scope}'
    if not parts:
        return f'"{_one_line(text)}" is an empty path'
    if rest.endswith("/"):
        return f'"{_one_line(text)}" ends with "/"; write the path without a trailing slash'
    if root is Root.PROJECT and parts[0] in ("~", "{outside}"):
        lead = _one_line(parts[0])
        return f'"{_one_line(text)}" starts with "{lead}", which is reserved for a replay root prefix'
    return ReplayPath(root, rel)


def parse_path(text: str, *, roots: frozenset[Root]) -> ReplayPath | str:
    """Parse a relative, `~/...`, or `{outside}/...` replay path, or return an error message."""
    return _parse_path(text, roots=roots)


def parse_include(text: str) -> SourcePath | str:
    """Parse a `[replay].include` path under project or home, or return an error message."""
    path = _parse_path(text, roots=frozenset({Root.PROJECT, Root.HOME}), include=True)
    if isinstance(path, str):
        return path
    return SourcePath(Root.HOME if path.root is Root.HOME else Root.PROJECT, path.rel)


def _reject_unknown(table: Mapping[str, object], known: Sequence[str], fail: Fail) -> None:
    for key in table:
        if key not in known:
            close = get_close_matches(key, known, n=1)
            hint = f'did you mean "{close[0]}"?' if close else f"expected {', '.join(known)}"
            fail(f'unknown key "{_one_line(key)}"; {hint}')


def _strings(value: object, fail: Fail) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        fail("must be a list of strings")
        return []
    return list(value)


def _freeze(value: JSON) -> FrozenJSON:
    if isinstance(value, dict):
        return MappingProxyType({key: _freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return tuple(_freeze(item) for item in value)
    return value


def _is_json_object(value: object) -> TypeGuard[dict[str, JSON]]:
    return isinstance(value, dict) and all(_is_json(item) for item in value.values())


def _is_json(value: object) -> bool:
    if isinstance(value, list):
        return all(_is_json(item) for item in value)
    if isinstance(value, float):
        return math.isfinite(value)
    return value is None or isinstance(value, str | int) or _is_json_object(value)


def _one_of(values: Iterable[str]) -> str:
    names = [f'"{value}"' for value in values]
    return f"{', '.join(names[:-1])} or {names[-1]}"


def _has_control(text: str) -> bool:
    return _CONTROL_RE.search(text) is not None


def _one_line(text: str) -> str:
    return _CONTROL_RE.sub("?", text)


def _show(value: object) -> str:
    return "nothing" if value is None else f'"{_one_line(value)}"' if isinstance(value, str) else repr(value)


__all__ = [
    "CASES_DIR", "CaseFileError", "Target", "discover", "load",
    "parse_file", "parse_include", "parse_path", "parse_replay", "parse_target",
]
