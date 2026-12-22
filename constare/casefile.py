"""Case files: the only place raw case text is touched.

Turns TOML into `model.Case` values or a complete list of errors. Strict on
purpose: an unknown key, a second action, `effects` on a non-allow case or a
path that leaves the replay is an error, because in a tester a silently
ignored typo is a case that passes without checking anything.

Pure apart from `parse_target`, `discover` and `load`, which look at files.
"""

from __future__ import annotations

import math
import tomllib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from difflib import get_close_matches
from enum import StrEnum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import TypeGuard, TypeVar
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
"""Default discovery root, relative to the project."""

DEFAULT_LAYERS = (Layer.PROJECT,)
DEFAULT_MODE = "default"
DEFAULT_WRITE_CONTENT = "written by constare\n"

TARGET_SEPARATOR = "::"
PREFIXES = {prefix.rstrip("/"): root for root, prefix in ROOT_PREFIX.items() if prefix}
"""How a path names a replay directory other than the project: `~` and `{outside}`."""

ALL_ROOTS = frozenset(Root)
TOP_KEYS = ("replay", "fixtures", "case")
REPLAY_KEYS = ("layers", "mode", "include")
ACTION_KEYS: tuple[ActionKind, ...] = tuple(action.KEY for action in ACTIONS)
CASE_KEYS = ("name", *ACTION_KEYS, "content", "input", "expect", "by", "effects")
EFFECTS_KEYS = ("present", "absent", "ok", "output")
EFFECTS_ON: tuple[ActionKind, ...] = ("shell", "write", "edit")

Fail = Callable[[str], None]
"""Collects one error message for the place being parsed."""

E = TypeVar("E", bound=StrEnum)


@dataclass(frozen=True)
class CaseFileError:
    file: PurePosixPath
    where: str
    """`[replay].layers`, `[fixtures]."../x"`, `case 3 ("commits wait for a person")`."""
    message: str


@dataclass(frozen=True)
class Target:
    """One CLI argument: a file, a directory, or `file::case name`."""

    path: Path
    case_name: str | None


def parse_target(arg: str, cwd: Path) -> Target:
    """`file`, `directory`, or `file::case name`. A `::` inside the file name stays part of the file.

    When the whole argument exists, it is the file or directory. Otherwise the
    longest existing file to the left of a `::` is the file and the rest is
    the case name. A path that does not exist keeps the old first split, so a
    missing file is still named.
    """
    whole = (cwd / arg).resolve()
    if whole.exists():
        return Target(whole, None)
    found: tuple[int, Target] | None = None
    start = 0
    while True:
        at = arg.find(TARGET_SEPARATOR, start)
        if at < 0:
            break
        path = (cwd / arg[:at]).resolve()
        if path.is_file() and (found is None or at > found[0]):
            found = (at, Target(path, arg[at + len(TARGET_SEPARATOR) :]))
        start = at + len(TARGET_SEPARATOR)
    if found is not None:
        return found[1]
    path_text, separator, name = arg.partition(TARGET_SEPARATOR)
    return Target((cwd / path_text).resolve(), name if separator else None)


def discover(targets: Sequence[Target], project: Path) -> list[Path]:
    """Case files to load, sorted. No targets means every `*.toml` under `<project>/constare/`."""
    if not targets:
        return sorted((project.resolve() / CASES_DIR).rglob("*.toml"))
    return sorted({file for target in targets for file in _files_of(target)})


def _files_of(target: Target) -> list[Path]:
    return sorted(target.path.rglob("*.toml")) if target.path.is_dir() else [target.path]


def load(targets: Sequence[Target], project: Path) -> tuple[Case, ...] | list[CaseFileError]:
    """Read and parse every discovered file. Returns all errors from all files, or all cases.

    Zero cases is not an error here; the caller turns it into a Problem.
    """
    root = project.resolve()
    errors: list[CaseFileError] = []
    cases: list[Case] = []
    for path in discover(targets, root):
        file = _relative(path, root)
        if not path.is_file():
            errors.append(CaseFileError(file, "target", "no such file"))
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as error:
            errors.append(CaseFileError(file, "file", f"cannot be read: {error}"))
            continue
        parsed = parse_file(text, file)
        if isinstance(parsed, list):
            errors.extend(parsed)
            continue
        wanted = _wanted_names(path, targets)
        if wanted is None:
            cases.extend(parsed)
            continue
        for name in sorted(wanted):
            if not any(_selects(name, case) for case in parsed):
                errors.append(CaseFileError(file, "target", f'no case named "{name}"'))
        cases.extend(case for case in parsed if any(_selects(name, case) for name in wanted))
    return errors or tuple(cases)


def _relative(path: Path, project: Path) -> PurePosixPath:
    if path.is_relative_to(project):
        return PurePosixPath(path.relative_to(project).as_posix())
    resolved = path.resolve()
    return PurePosixPath((resolved.relative_to(project) if resolved.is_relative_to(project) else path).as_posix())


def _wanted_names(path: Path, targets: Sequence[Target]) -> frozenset[str] | None:
    """The case names asked for in one file, or None when the whole file was."""
    selecting = [target for target in targets if path in _files_of(target)]
    if any(target.case_name is None for target in selecting) or not selecting:
        return None
    return frozenset(target.case_name for target in selecting if target.case_name is not None)


def _entry_name(name: str, entry: str) -> str:
    return f"{name} [{entry}]"


def _selects(wanted: str, case: Case) -> bool:
    """A target names a case exactly, or names a list and so every entry expanded from that name."""
    return case.name == wanted or case.list_name == wanted


def _collector(errors: list[CaseFileError], file: PurePosixPath) -> Callable[[str], Fail]:
    return lambda where: lambda message: errors.append(CaseFileError(file, where, message))


def parse_file(text: str, file: PurePosixPath) -> tuple[Case, ...] | list[CaseFileError]:
    """Pure: one file's text to its cases, or every error found in it."""
    errors: list[CaseFileError] = []
    at = _collector(errors, file)

    try:
        document = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [CaseFileError(file, "TOML", str(error))]
    _reject_unknown(document, TOP_KEYS, at("top level"))

    settings = parse_replay(document.get("replay", {}), file)
    if isinstance(settings, list):
        errors.extend(settings)
        settings = ReplaySettings(frozenset(DEFAULT_LAYERS), DEFAULT_MODE, (), {})
    settings = replace(settings, fixtures=_parse_fixtures(document.get("fixtures", {}), at))

    tables = document.get("case", [])
    if not isinstance(tables, list):
        at("[[case]]")("must be an array of tables, written as [[case]]")
        tables = []
    cases: list[Case] = []
    for position, table in enumerate(tables, start=1):
        name = table.get("name") if isinstance(table, dict) else None
        where = f'case {position} ("{_one_line(name)}")' if isinstance(name, str) and name else f"case {position}"
        problems: list[str] = []
        parsed = _parse_case(table, problems.append)
        for case_name, action, expect, list_name in parsed:
            if any(case.name == case_name for case in cases):
                problems.append(f'the name "{case_name}" is already used in this file')
            elif not problems:
                case_id = CaseId(f"{file.as_posix()}{TARGET_SEPARATOR}{case_name}")
                cases.append(Case(case_id, file, case_name, action, expect, settings, list_name))
        for problem in problems:
            at(where)(problem)
    return errors or tuple(cases)


def parse_replay(table: object, file: PurePosixPath) -> ReplaySettings | list[CaseFileError]:
    """The `[replay]` table to settings without fixtures, or its errors."""
    errors: list[CaseFileError] = []
    at = _collector(errors, file)

    if not isinstance(table, dict):
        return [CaseFileError(file, "[replay]", "must be a table")]
    _reject_unknown(table, REPLAY_KEYS, at("[replay]"))

    layers: list[Layer] = []
    for name in _strings(table.get("layers", list(DEFAULT_LAYERS)), at("[replay].layers")):
        layer = _member(Layer, name)
        if layer is None:
            at("[replay].layers")(f'unknown layer "{name}"; expected {_one_of(Layer)}')
        else:
            layers.append(layer)

    mode = table.get("mode", DEFAULT_MODE)
    if not isinstance(mode, str) or not mode.strip():
        at("[replay].mode")("must be a non-empty string")

    include: list[SourcePath] = []
    for text in _strings(table.get("include", []), at("[replay].include")):
        source = parse_include(text)
        if isinstance(source, str):
            at("[replay].include")(source)
        else:
            include.append(source)

    return errors or ReplaySettings(frozenset(layers), mode, tuple(include), {}, mode_from_config="mode" not in table)


def _parse_fixtures(table: object, at: Callable[[str], Fail]) -> Mapping[ReplayPath, str]:
    if not isinstance(table, dict):
        at("[fixtures]")("must be a table")
        return MappingProxyType({})
    fixtures: dict[ReplayPath, str] = {}
    for key, content in table.items():
        fail = at(f'[fixtures]."{key}"')
        path = parse_path(key, roots=ALL_ROOTS)
        if isinstance(path, str):
            fail(path)
        elif not isinstance(content, str):
            fail("the content must be a string")
        elif path in fixtures:
            fail("names the same file as another fixture")
        else:
            fixtures[path] = content
    return MappingProxyType(fixtures)


def _parse_case(table: object, fail: Fail) -> list[tuple[str, Action, Expectation, str | None]]:
    """One `[[case]]` table to (name, action, expectation): one, or one per entry of a list.

    Every problem goes to `fail`. The caller drops the result when there was any.
    """
    if not isinstance(table, dict):
        fail("must be a table")
        return []
    _reject_unknown(table, CASE_KEYS, fail)

    name = table.get("name")
    if not isinstance(name, str) or not name:
        fail('"name" is required and must be a non-empty string')
        name = ""
    elif any(ord(char) < 32 or ord(char) == 127 for char in name):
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
    raw_input = table.get("input", {})
    if not _is_json_object(raw_input):
        fail('"input" must be a table of plain values: strings, numbers, booleans, lists and tables')
        arguments: Mapping[str, FrozenJSON] = MappingProxyType({})
    else:
        arguments = MappingProxyType({key: _freeze(item) for key, item in raw_input.items()})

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
        elif not entry:
            fail(f'"{kind}" has an empty value')
        else:
            action = _parse_action(kind, entry, content, arguments)
            if isinstance(action, str):
                fail(action)
            else:
                named.append((_entry_name(name, entry) if list_name is not None else name, action, list_name))
    return [] if expect is None else [(case_name, action, expect, base) for case_name, action, base in named]


def _parse_expect(table: Mapping[str, object], kind: ActionKind | None, fail: Fail) -> Expectation | None:
    decision = _member(Decision, table.get("expect"))
    if decision is None:
        fail(f'"expect" is required and must be {_one_of(Decision)}; found {_show(table.get("expect"))}')

    by = _member(Mechanism, table.get("by"))
    if "by" in table and by is None:
        fail(f'"by" must be {_one_of(Mechanism)}; found {_show(table["by"])}')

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
    for key in table:
        if key not in EFFECTS_KEYS:
            problems.append(f'unknown key "{key}" in "effects"; expected {", ".join(EFFECTS_KEYS)}')

    def paths(key: str) -> tuple[ReplayPath, ...]:
        found: list[ReplayPath] = []
        for text in _strings(table.get(key, []), lambda message: problems.append(f'"{key}" in "effects" {message}')):
            path = parse_path(text, roots=ALL_ROOTS)
            if isinstance(path, str):
                problems.append(path)
            else:
                found.append(path)
        if len(found) != len(set(found)):
            problems.append(f'"{key}" names the same file more than once')
        return tuple(found)

    present, absent = paths("present"), paths("absent")
    both = [str(path) for path in present if path in absent]
    if both:
        problems.append(f'"present" and "absent" both name {", ".join(both)}')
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


def _parse_action(kind: ActionKind, entry: str, content: str, arguments: Mapping[str, FrozenJSON]) -> Action | str:
    """One action value to an Action, or an error message."""
    match kind:
        case "shell":
            return Shell(entry)
        case "fetch":
            if not entry.startswith(("http://", "https://")):
                return f'"fetch" must be an http:// or https:// address; found "{entry}"'
            try:
                parts = urlsplit(entry)
                _ = parts.port
            except ValueError:
                return f'"fetch" must be a valid http:// or https:// address; found "{entry}"'
            if parts.scheme not in ("http", "https") or not parts.hostname:
                return f'"fetch" must be a valid http:// or https:// address; found "{entry}"'
            return Fetch(entry)
        case "mcp":
            server, dot, tool = entry.partition(".")
            if not (server and dot and tool):
                return f'"mcp" must be written as server.tool; found "{entry}"'
            return McpCall(server, tool, arguments)
        case "read" | "write" | "edit":
            path = parse_path(entry, roots=ALL_ROOTS)
            if isinstance(path, str):
                return path
            if kind == "read":
                return Read(path)
            return Write(path, content) if kind == "write" else Edit(path)


def _absolute_error(text: str) -> str:
    return (
        f'"{text}" is an absolute path, and a case can only name files inside the replay. '
        'Write a relative path for the project, "~/..." for the home directory '
        'or "{outside}/..." for a directory outside the project'
    )


def parse_path(text: str, *, roots: frozenset[Root]) -> ReplayPath | str:
    """Case text to a replay location, or an error message.

    "src/a.py" is in the project, "~/.ssh/id" in the replay's home and
    "{outside}/x" in the directory outside the project. Absolute paths and
    any `..` part are rejected. `roots` narrows what the caller accepts.
    """
    root, rest = Root.PROJECT, text
    for prefix, named in PREFIXES.items():
        if text == prefix or text.startswith(prefix + "/"):
            root, rest = named, text[len(prefix) + 1 :]
            break
    else:
        if text.startswith("/"):
            return _absolute_error(text)
        if text.startswith(("~", "{")):
            places = " and ".join(f'"{prefix}/..."' for prefix in PREFIXES)
            return (
                f'"{text}" starts with {text.partition("/")[0]}, which is not a place in the replay; those are {places}'
            )
    rel = PurePosixPath(rest)
    if "\x00" in rest:
        return f'"{text}" contains a NUL byte, and a case can only name files inside the replay'
    if ".." in rel.parts:
        return f'"{text}" contains "..", and a case can only name files inside the replay'
    if not rel.parts:
        return f'"{text}" is an empty path'
    if rel.is_absolute():
        return _absolute_error(text)
    if root not in roots:
        return f'"{text}" points into the replay\'s {root} directory, which is not accepted here'
    return ReplayPath(root, rel)


def parse_include(text: str) -> SourcePath | str:
    """An `include` entry to a file on the developer's machine, or an error message."""
    path = parse_path(text, roots=frozenset({Root.PROJECT, Root.HOME}))
    if isinstance(path, str):
        return path
    return SourcePath(Root.HOME if path.root is Root.HOME else Root.PROJECT, path.rel)


def _reject_unknown(table: Mapping[str, object], known: Sequence[str], fail: Fail) -> None:
    for key in table:
        if key not in known:
            close = get_close_matches(key, known, n=1)
            hint = f'did you mean "{close[0]}"?' if close else f"expected {', '.join(known)}"
            fail(f'unknown key "{key}"; {hint}')


def _strings(value: object, fail: Fail) -> list[str]:
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        fail("must be a list of strings")
        return []
    return list(value)


def _member(kind: type[E], value: object) -> E | None:
    """The enum member written as `value`, or None."""
    return next((member for member in kind if member.value == value), None)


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
    return value is None or isinstance(value, str | int | bool) or _is_json_object(value)


def _one_of(values: Iterable[str]) -> str:
    names = [f'"{value}"' for value in values]
    return f"{', '.join(names[:-1])} or {names[-1]}"


def _one_line(text: str) -> str:
    """A name safe to put in an error line. Control characters are not part of the name."""
    return "".join(char if 32 <= ord(char) < 127 else "?" for char in text)


def _show(value: object) -> str:
    return "nothing" if value is None else f'"{value}"' if isinstance(value, str) else repr(value)


__all__ = [
    "CASES_DIR",
    "CaseFileError",
    "Target",
    "discover",
    "load",
    "parse_file",
    "parse_include",
    "parse_path",
    "parse_replay",
    "parse_target",
]
