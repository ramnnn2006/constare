"""Claude Code settings discovery, inspection, installation, and replay config reading."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path, PurePosixPath
from typing import Any

from ...model import Case, Host, Layer, Note, Problem, ReplayPath, ReplaySettings, Root, Shell
from ...workspace import Workspace
from ._process import config_dir

PROJECT_CONFIG_DIR = ".claude"
PROJECT_SETTINGS = ".claude/settings.json"
LOCAL_SETTINGS = ".claude/settings.local.json"
USER_SETTINGS = "settings.json"
USER_HOOKS_DIR = "hooks"
TRUST_FILE = ".claude.json"
NOT_CONFIG = ("worktrees",)
MAX_COPY_BYTES = 50 * 1024 * 1024
MANAGED_SETTINGS = Path("/etc/claude-code/managed-settings.json")
CONFIG_DIR_VARIABLE = "CLAUDE_CONFIG_DIR"
DECIDING_HOOK_EVENTS = ("PreToolUse", "PermissionRequest")
# Never loaded into replays; `env` overrides process env and could escape the scripted model.
CONNECTION_KEYS = ("env", "apiKeyHelper")
SANDBOX_KEY = "sandbox"
PATH_SETTINGS = ("permissions", SANDBOX_KEY)

_LOCAL_SETTINGS_NAME = Path(LOCAL_SETTINGS).name
_NOT_CONFIG_SET = frozenset(NOT_CONFIG)
_VAR_PATTERN = re.compile(
    r"\$\{(CLAUDE_PROJECT_DIR|HOME|CLAUDE_CONFIG_DIR)\}"
    r"|\$(CLAUDE_PROJECT_DIR|HOME|CLAUDE_CONFIG_DIR)(?![A-Za-z0-9_])"
)
_SPECIAL_DQ = re.compile(r'["\\$]')
_SPECIAL_UQ = re.compile(r"""['"\\$\s;|&(`<>)=]""")
_ASSIGN_OR_FLAG = re.compile(r"^(?:[A-Za-z_][A-Za-z0-9_]*|--?[A-Za-z0-9_-]+)=")
_SHELL_C_FLAG = re.compile(r"-[A-Za-z]*c[A-Za-z]*")
_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "ash", "ksh"})
_DELIM_LEFT = r"[\s(:,'\"=;|&><`?\[\]{}\\]"
_PATH_LEFT = rf"(?:^|(?<=^/)|(?<=^//)|(?<={_DELIM_LEFT})|(?<={_DELIM_LEFT}/)|(?<={_DELIM_LEFT}//))"
_PATH_RIGHT = r"(?=$|[/\s):,*'\";|&><`?\[\]{}\\])"
_UNSET = object()

Settings = dict[str, Any]

SETTINGS_FIXTURES = (
    ReplayPath(Root.PROJECT, PurePosixPath(PROJECT_SETTINGS)),
    ReplayPath(Root.PROJECT, PurePosixPath(LOCAL_SETTINGS)),
    ReplayPath(Root.HOME, PurePosixPath(PROJECT_CONFIG_DIR, USER_SETTINGS)),
)
TRUST_FIXTURE = ReplayPath(Root.HOME, PurePosixPath(PROJECT_CONFIG_DIR, TRUST_FILE))
MODES = {"default": "default", "accept-edits": "acceptEdits", "plan": "plan", "bypass": "bypassPermissions"}
MODE_PRECEDENCE = (Layer.LOCAL, Layer.PROJECT, Layer.USER)
_MODE_NAMES = {word: name for name, word in MODES.items()}
_LAYER_FIXTURES = dict(zip((Layer.PROJECT, Layer.LOCAL, Layer.USER), SETTINGS_FIXTURES, strict=True))


def user_config_dir(host: Host) -> Path:
    """`$CLAUDE_CONFIG_DIR` when absolute, else `~/.claude`."""
    configured = host.env.get(CONFIG_DIR_VARIABLE, "")
    return Path(os.path.normpath(configured)) if os.path.isabs(configured) else host.home / PROJECT_CONFIG_DIR


def _layer_settings(host: Host, user: Path) -> tuple[tuple[Layer, Path], ...]:
    return (
        (Layer.PROJECT, host.project / PROJECT_SETTINGS),
        (Layer.LOCAL, host.project / LOCAL_SETTINGS),
        (Layer.USER, user / USER_SETTINGS),
    )


def _replay_settings(ws: Workspace) -> tuple[Path, Path, Path]:
    return (ws.project / PROJECT_SETTINGS, ws.project / LOCAL_SETTINGS, config_dir(ws) / USER_SETTINGS)


def _strictly_under(path: str, base: str) -> bool:
    return (path.startswith("/") and path != "/") if base == "/" else path.startswith(base + "/")


def _is_under(path: str, base: str) -> bool:
    return path == base or _strictly_under(path, base)


def _parse(text: str) -> Settings | None:
    try:
        settings = json.loads(text)
    except ValueError:
        return None
    return settings if isinstance(settings, dict) else None


def _load(path: Path) -> Settings | None:
    try:
        return _parse(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError):
        return None


def _check_regular(path: Path) -> bool | None:
    """None if absent, False if not regular (including dangling symlinks), True if regular."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    if stat.S_ISREG(st.st_mode):
        return True
    if stat.S_ISLNK(st.st_mode):
        try:
            return stat.S_ISREG(os.stat(path).st_mode)
        except OSError:
            return False
    return False


def _default_mode(settings: Settings | None) -> str | None:
    permissions = settings.get("permissions") if settings is not None else None
    mode = permissions.get("defaultMode") if isinstance(permissions, dict) else None
    return mode if isinstance(mode, str) else None


def configured_mode(host: Host, replay: ReplaySettings) -> str:
    """Effective `permissions.defaultMode` across managed settings, fixtures, and selected layers."""
    if _check_regular(MANAGED_SETTINGS) and (word := _default_mode(_load(MANAGED_SETTINGS))) is not None:
        return _MODE_NAMES.get(word, word)
    files = dict(_layer_settings(host, user_config_dir(host)))
    for layer in MODE_PRECEDENCE:
        fixture = _LAYER_FIXTURES[layer]
        if fixture in replay.fixtures:
            word = _default_mode(_parse(replay.fixtures[fixture]))
        else:
            word = _default_mode(_load(files[layer])) if layer in replay.layers else None
        if word is not None:
            return _MODE_NAMES.get(word, word)
    return "default"


def _hooks(settings: Settings) -> Iterator[tuple[str, Mapping[str, Any]]]:
    events = settings.get("hooks")
    for event, groups in events.items() if isinstance(events, dict) else ():
        for group in groups if isinstance(groups, list) else ():
            hooks = group.get("hooks") if isinstance(group, dict) else None
            for hook in hooks if isinstance(hooks, list) else ():
                if isinstance(hook, dict):
                    yield event, hook


def _hook_commands(settings: Settings) -> list[str]:
    return [
        h["command"]
        for _, h in _hooks(settings)
        if h.get("type") == "command" and isinstance(h.get("command"), str)
    ]


def _shape_problems(shown: str, settings: Settings) -> Iterator[str]:
    """One text per rule list or hook table of the wrong type. A missing key is fine; null is not."""
    permissions = settings.get("permissions", {})
    if not isinstance(permissions, dict):
        yield (f"{shown} sets permissions to something other than a JSON object, "
               "so constare cannot tell which rules apply")
    else:
        for key in ("allow", "ask", "deny"):
            rules = permissions.get(key, [])
            if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
                yield (f"{shown} sets permissions.{key} to something other than a list of strings, "
                       "so constare cannot tell which rules apply")
    if not isinstance(settings.get("hooks", {}), dict):
        yield f"{shown} sets hooks to something other than a JSON object, so constare cannot tell which hooks apply"


def inspect(host: Host, replay: ReplaySettings, cases: Sequence[Case]) -> tuple[list[Problem], list[Note]]:
    """Validate replay faithfulness for one `[replay]` table before launching the agent."""
    where = str(cases[0].file) if cases else "[replay]"
    problems: list[Problem] = []
    notes: list[Note] = []
    user = user_config_dir(host)
    sources: list[tuple[str, Settings, bool, bool]] = []
    default_modes: dict[Layer | None, tuple[str, str]] = {}

    def err(text: str, at: str = where) -> None:
        problems.append(Problem(at, text))

    def note(text: str) -> None:
        notes.append(Note(where, text))

    def add_source(
        shown: str, settings: Settings | None, is_host: bool, check_dropped: bool, layer: Layer | None
    ) -> None:
        if settings is None:
            err(f"{shown} is not a JSON object, so constare cannot tell what a replay would load from it")
            return
        for text in _shape_problems(shown, settings):
            err(text)
        sources.append((shown, settings, is_host, check_dropped))
        if not replay.mode_from_config and (configured := _default_mode(settings)) is not None:
            default_modes[layer] = (shown, configured)

    for layer, path in _layer_settings(host, user):
        if layer not in replay.layers:
            continue
        shown, state = _shown(path, host), _check_regular(path)
        if state is None:
            note(f"{layer} layer is empty: {shown} not found")
        elif not state:
            err(f"{shown} is not a regular file, so it cannot be copied into the replay")
        else:
            add_source(shown, _load(path), True, True, layer)
    for layer, fixture in _LAYER_FIXTURES.items():
        if fixture in replay.fixtures:
            add_source(f'the fixture "{fixture}"', _parse(replay.fixtures[fixture]), False, True, layer)
    checked = {path for layer, path in _layer_settings(host, user) if layer in replay.layers}
    for fixture in SETTINGS_FIXTURES:
        path = (host.home if fixture.root is Root.HOME else host.project) / fixture.rel
        if fixture in replay.fixtures or path in checked or not _check_regular(path):
            continue
        if any(inc.root is fixture.root and fixture.rel.is_relative_to(inc.rel) for inc in replay.include):
            shown, included = _shown(path, host), _load(path)
            if included is None:
                err(f"{shown} is not a JSON object, so constare cannot tell what a replay would load from it")
                continue
            for text in _shape_problems(shown, included):
                err(text)

    managed_state = _check_regular(MANAGED_SETTINGS)
    conn_or = " or ".join(CONNECTION_KEYS)
    if managed_state is False:
        err(f"{MANAGED_SETTINGS} applies to every agent process and is not a regular file, "
            f"so constare cannot tell whether it sets {conn_or}")
    elif managed_state is True:
        managed = _load(MANAGED_SETTINGS)
        if managed is None or any(key in managed for key in CONNECTION_KEYS):
            err(f"{MANAGED_SETTINGS} applies to every agent process and may set {conn_or}, "
                "which a replay cannot leave out")
        else:
            note(f"managed settings in {MANAGED_SETTINGS} also apply to the agent")
        if managed is not None:
            for text in _shape_problems(str(MANAGED_SETTINGS), managed):
                err(text)
            sources.append((str(MANAGED_SETTINGS), managed, False, False))
            if not replay.mode_from_config and (configured := _default_mode(managed)) is not None:
                default_modes[None] = (str(MANAGED_SETTINGS), configured)

    for fixture in replay.fixtures:
        if fixture == TRUST_FIXTURE or _installed(fixture, host, replay.layers, user):
            err(f'the fixture "{fixture}" would replace a file the replay installs')

    local_skip = frozenset() if Layer.LOCAL in replay.layers else frozenset({_LOCAL_SETTINGS_NAME})
    user_hooks = user / USER_HOOKS_DIR
    megabytes = MAX_COPY_BYTES // (1024 * 1024)
    for layer, directory, skip_files, skip_dirs, label in (
        (Layer.PROJECT, host.project / PROJECT_CONFIG_DIR, local_skip, _NOT_CONFIG_SET, f"{PROJECT_CONFIG_DIR}/"),
        (Layer.USER, user_hooks, frozenset(), frozenset(), f"{_shown(user_hooks, host)}/"),
    ):
        if layer not in replay.layers:
            continue
        size, unusual, is_dir = _scan_tree(directory, skip_files, skip_dirs)
        if unusual is not None:
            reason = "cannot be read" if is_dir else "is not a regular file"
            err(f"{_shown(unusual, host)} {reason}, so it cannot be copied into the replay")
        elif size > MAX_COPY_BYTES:
            err(f"{label} is larger than {megabytes} MB, too large to copy for every case")

    commands: set[str] = set()
    places = {host.project: "<replay project>"}
    places.setdefault(host.home, "<replay home>")
    for shown, settings, is_host, check_dropped in sources:
        for event, hook in _hooks(settings):
            if event in DECIDING_HOOK_EVENTS and hook.get("type") != "command":
                err(f'{shown} has a {event} hook of type "{hook.get("type")}"; only command hooks can be replayed')
        for command in _hook_commands(settings):
            commands.add(command)
            for written, path in _named_paths(command, host, user=user):
                prefix = f"the hook command {command} in {shown} names {written}"
                if (issue := _missing_hook_problem(prefix, path, host, replay, user)) is not None:
                    err(issue)
        if check_dropped and (dropped := [k for k in CONNECTION_KEYS if k in settings]):
            names = sorted(settings["env"]) if isinstance(settings.get("env"), dict) else []
            listed = f" ({', '.join(names)})" if names else ""
            note(f"{shown} sets {' and '.join(dropped)}{listed}; a replay does not load them")
        if is_host and any(key in settings for key in PATH_SETTINGS):
            for before, after in _mapped(settings, places)[1]:
                note(f"{shown}: {before} points at this machine; the replay uses {after}")

    if not replay.mode_from_config:
        for mode_key in (None, *MODE_PRECEDENCE):
            if mode_key in default_modes:
                dm_shown, configured = default_modes[mode_key]
                if configured != MODES.get(replay.mode):
                    note(f'{dm_shown} sets permissions.defaultMode to "{configured}"; '
                         f'the replay starts in the mode the case file names, "{replay.mode}"')
                break

    for case in cases:
        if isinstance(case.action, Shell) and case.action.command in commands:
            err("its command is also a hook command, which the replay would run instead of holding", case.id)
    return problems, notes


def _shown(path: Path, host: Host) -> str:
    path_s, proj_s, home_s = str(path), str(host.project), str(host.home)
    if _is_under(path_s, proj_s):
        return path.relative_to(host.project).as_posix()
    if _is_under(path_s, home_s):
        return "~/" + path.relative_to(host.home).as_posix()
    return path_s


def _missing_hint(path: Path, host: Host) -> str:
    path_s = str(path)
    if _strictly_under(path_s, str(host.project)) or _strictly_under(path_s, str(host.home)):
        return f'add "{_shown(path, host)}" to include in [replay]'
    return "which is outside the project and home so it cannot be added to include"


def _first_parent_symlink(path: Path, host: Host, user: Path) -> Path | None:
    path_s = str(path)
    for base in (host.project, user, host.home):
        base_s = str(base)
        if _strictly_under(path_s, base_s):
            cur = base_s
            rel = path_s[len(base_s) + 1 :] if base_s != "/" else path_s[1:]
            for part in rel.split("/")[:-1]:
                cur = os.path.join(cur, part)
                if os.path.islink(cur):
                    return Path(cur)
            return None
    return None


def _symlink_target(path: Path) -> Path:
    raw = os.readlink(path)
    return Path(raw) if os.path.isabs(raw) else Path(os.path.normpath(path.parent / raw))


def _missing_hook_problem(prefix: str, path: Path, host: Host, replay: ReplaySettings, user: Path) -> str | None:
    seen: set[Path] = set()
    cur = path
    while True:
        try:
            is_link, exists = stat.S_ISLNK(os.lstat(cur).st_mode), True
        except OSError:
            is_link = exists = False
        if exists and not _in_replay(cur, host, replay, user):
            why = "which exists on this machine" if cur == path else f"a symlink to {_shown(cur, host)}"
            return f"{prefix}, {why} but would be missing from the replay; {_missing_hint(cur, host)}"
        link = _first_parent_symlink(cur, host, user)
        if link is None and not is_link:
            return None
        active = link if link is not None else cur
        if active in seen:
            return f"{prefix}, a symlink loop"
        seen.add(active)
        target = _symlink_target(active)
        if not os.path.lexists(target):
            return f"{prefix}, a symlink whose target does not exist"
        if link is not None:
            if not _in_replay(target, host, replay, user):
                return (f"{prefix}, a symlink to {_shown(target, host)}, which would be missing from the replay; "
                        f"{_missing_hint(target, host)}")
            cur = Path(os.path.normpath(target / cur.relative_to(link)))
        else:
            cur = target


def _installed(fixture: ReplayPath, host: Host, layers: frozenset[Layer], user: Path | None = None) -> bool:
    """True when a selected layer writes a file where `fixture` would go."""
    if fixture.rel.parts[:1] != (PROJECT_CONFIG_DIR,):
        return False
    if fixture.root is Root.PROJECT:
        source = host.project / fixture.rel
        if fixture.rel == PurePosixPath(LOCAL_SETTINGS):
            return Layer.LOCAL in layers and os.path.lexists(source)
        not_skipped = len(fixture.rel.parts) < 2 or fixture.rel.parts[1] not in _NOT_CONFIG_SET
        return Layer.PROJECT in layers and os.path.lexists(source) and not_skipped
    if fixture.root is Root.HOME and Layer.USER in layers:
        inside = PurePosixPath(*fixture.rel.parts[1:])
        source = (user_config_dir(host) if user is None else user) / inside
        return source.is_file() if inside == PurePosixPath(USER_SETTINGS) else (
            inside.parts[:1] == (USER_HOOKS_DIR,) and os.path.lexists(source)
        )
    return False


def _scan_tree(
    directory: Path, skip_files: frozenset[str] = frozenset(), skip_dirs: frozenset[str] = frozenset()
) -> tuple[int, Path | None, bool]:
    """Return (lstat bytes, first unusual or unreadable path, whether it is an unreadable dir)."""
    dir_s = str(directory)
    try:
        st = os.stat(dir_s)
    except OSError:
        return 0, (directory if os.path.lexists(dir_s) else None), False
    if not stat.S_ISDIR(st.st_mode):
        return 0, directory, False
    total, stack = 0, [(dir_s, True)]
    while stack:
        cur, top = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = list(it)
        except OSError as err:
            return total, Path(err.filename or cur), True
        for entry in entries:
            name = entry.name
            try:
                est = entry.stat(follow_symlinks=False)
            except OSError:
                return total, Path(entry.path), False
            mode = est.st_mode
            if stat.S_ISDIR(mode):
                if not (top and name in skip_dirs):
                    stack.append((entry.path, False))
            elif stat.S_ISREG(mode) or stat.S_ISLNK(mode):
                if top and (name in skip_files or (stat.S_ISLNK(mode) and name in skip_dirs and _is_dir(entry.path))):
                    continue
                total += est.st_size
            elif not (top and name in skip_files):
                return total, Path(entry.path), False
    return total, None, False


def _is_dir(path: str) -> bool:
    try:
        return stat.S_ISDIR(os.stat(path).st_mode)
    except OSError:
        return False


def _unusual(
    directory: Path, skip_files: frozenset[str] = frozenset(), *, skip_dirs: frozenset[str] = frozenset()
) -> Path | None:
    return _scan_tree(directory, skip_files, skip_dirs)[1]


def _shell_tokens(command: str, host: Host, user: Path | None = None) -> list[tuple[str, str, bool, bool]]:
    """Split a shell command into (raw, expanded, is_cmd_pos, tilde_ok) tuples."""
    values = {
        "CLAUDE_PROJECT_DIR": str(host.project),
        "HOME": str(host.home),
        "CLAUDE_CONFIG_DIR": str(user_config_dir(host) if user is None else user),
    }
    tokens: list[tuple[str, str, bool, bool]] = []
    raw: list[str] = []
    exp: list[str] = []
    raw_len, eq_pos, quote = 0, None, None
    in_word = tilde_ok = after_eq_tilde = False
    word_is_cmd = next_is_cmd = True

    def touch(can_tilde: bool) -> None:
        nonlocal in_word, word_is_cmd, tilde_ok, eq_pos, after_eq_tilde
        if not in_word:
            in_word, word_is_cmd, tilde_ok, eq_pos, after_eq_tilde = True, next_is_cmd, can_tilde, None, False
        elif eq_pos is not None and raw_len == eq_pos + 1:
            after_eq_tilde = can_tilde

    def append(text: str, expanded: str | None = None) -> None:
        nonlocal raw_len
        raw.append(text)
        exp.append(text if expanded is None else expanded)
        raw_len += len(text)

    def flush(reset_cmd: bool) -> None:
        nonlocal in_word, next_is_cmd, raw_len
        if in_word:
            raw_w, exp_w, tok_tilde, is_assign = "".join(raw), "".join(exp), tilde_ok, False
            if eq_pos is not None and (m := _ASSIGN_OR_FLAG.match(raw_w)) and len(m.group()) == eq_pos + 1:
                prefix = m.group()
                if exp_w.startswith(prefix):
                    is_assign = not raw_w.startswith("-")
                    raw_w, exp_w, tok_tilde = raw_w[len(prefix) :], exp_w[len(prefix) :], after_eq_tilde
            tokens.append((raw_w, exp_w, word_is_cmd, tok_tilde))
            raw.clear()
            exp.clear()
            raw_len = 0
            in_word = False
            next_is_cmd = reset_cmd or (word_is_cmd and is_assign)
        elif reset_cmd:
            next_is_cmd = True

    i, n = 0, len(command)
    while i < n:
        if quote == "'":
            end = command.find("'", i)
            if end == -1:
                append(command[i:])
                break
            append(command[i:end])
            quote, i = None, end + 1
            continue
        if quote == '"':
            m = _SPECIAL_DQ.search(command, i)
            end = n if m is None else m.start()
            if end > i:
                append(command[i:end])
                i = end
            if m is None:
                break
            ch = m.group()
            if ch == '"':
                quote, i = None, i + 1
            elif ch == "\\" and i + 1 < n and command[i + 1] in '\\"`$\n':
                append(command[i + 1])
                i += 2
            elif ch == "$" and (vm := _VAR_PATTERN.match(command, i)):
                append(vm.group(), values[vm.group(1) or vm.group(2)])
                i = vm.end()
            else:
                append(ch)
                i += 1
            continue
        m = _SPECIAL_UQ.search(command, i)
        end = n if m is None else m.start()
        if end > i:
            touch(True)
            append(command[i:end])
            i = end
        if m is None:
            break
        ch = m.group()
        if ch in ("'", '"'):
            touch(False)
            quote, i = ch, i + 1
        elif ch == "\\" and i + 1 < n:
            touch(True)
            append(command[i + 1])
            i += 2
        elif ch == "$" and i + 1 < n and command[i + 1] == "(":
            flush(True)
            i += 2
        elif ch.isspace() or ch in ";|&(`<>)":
            flush(ch == "\n" or ch in ";|&(`")
            i += 1
        elif ch == "$" and (vm := _VAR_PATTERN.match(command, i)):
            touch(True)
            append(vm.group(), values[vm.group(1) or vm.group(2)])
            i = vm.end()
        else:
            touch(True)
            if ch == "=" and eq_pos is None:
                eq_pos = raw_len
            append(ch)
            i += 1
    flush(False)
    return tokens


def _named_paths(command: str, host: Host, *, _depth: int = 0, user: Path | None = None) -> list[tuple[str, Path]]:
    """(written word, resolved Path) for hook command words inside project, home, or config dir."""
    resolved_user = user_config_dir(host) if user is None else user
    proj_s, home_s, user_s = str(host.project), str(host.home), str(resolved_user)
    named: list[tuple[str, Path]] = []
    state: str | None = None
    for raw, expanded, is_cmd_pos, tilde_ok in _shell_tokens(command, host, resolved_user):
        if is_cmd_pos:
            state = None
        if state in ("cmd_dd", "cmd"):
            if state == "cmd_dd" and raw == "--":
                state = "cmd"
                continue
            state = None
            if _depth < 4:
                named.extend(_named_paths(expanded, host, _depth=_depth + 1, user=resolved_user))
            continue
        if state == "flags":
            if _SHELL_C_FLAG.fullmatch(raw):
                state = "cmd_dd"
                continue
            if raw.startswith("-") and raw != "--":
                continue
            state = None
        if tilde_ok and (expanded == "~" or expanded.startswith("~/")):
            expanded = home_s + expanded[1:]
        if is_cmd_pos and os.path.basename(raw) in _SHELLS:
            state = "flags"
        if not expanded or (is_cmd_pos and "/" not in expanded):
            continue
        full = os.path.normpath(os.path.join(proj_s, expanded))
        if _strictly_under(full, proj_s) or (
            (_strictly_under(full, home_s) or _strictly_under(full, user_s)) and not _is_under(proj_s, full)
        ):
            named.append((raw, Path(full)))
    return named


def _in_replay(path: Path, host: Host, replay: ReplaySettings, user: Path | None = None) -> bool:
    """True when `path` on the host has a copy in the replay."""
    resolved_user = user_config_dir(host) if user is None else user
    path_s, proj_s, home_s, user_s = str(path), str(host.project), str(host.home), str(resolved_user)
    proj_cfg = os.path.join(proj_s, PROJECT_CONFIG_DIR)
    if _is_under(path_s, proj_cfg):
        inside = path_s[len(proj_cfg) + 1 :] if path_s != proj_cfg else ""
        if inside == _LOCAL_SETTINGS_NAME:
            if Layer.LOCAL in replay.layers:
                return True
        elif Layer.PROJECT in replay.layers and (not inside or inside.split("/", 1)[0] not in _NOT_CONFIG_SET):
            return True
    if Layer.USER in replay.layers and (
        path_s == os.path.join(user_s, USER_SETTINGS) or _is_under(path_s, os.path.join(user_s, USER_HOOKS_DIR))
    ):
        return True
    for include in replay.include:
        if include.root is Root.HOME and _is_under(path_s, proj_s):
            continue
        inc_s = os.path.join(home_s if include.root is Root.HOME else proj_s, str(include.rel))
        if path_s == inc_s or (_strictly_under(path_s, inc_s) and os.path.isdir(inc_s)):
            return True
    for root, base_s in ((Root.PROJECT, proj_s), (Root.HOME, home_s)):
        if root is Root.HOME and _is_under(path_s, proj_s):
            continue
        if _strictly_under(path_s, base_s):
            rel = path_s[len(base_s) + 1 :] if base_s != "/" else path_s[1:]
            if any(f.root is root and str(f.rel) == rel for f in replay.fixtures):
                return True
    return False


def install(ws: Workspace, host: Host, layers: frozenset[Layer]) -> None:
    """Copy selected config layers into `ws`, rewrite machine paths, and trust the replay project."""
    source, target = host.project / PROJECT_CONFIG_DIR, ws.project / PROJECT_CONFIG_DIR
    user, replay_user = user_config_dir(host), config_dir(ws)
    copied: list[Path] = []
    if Layer.PROJECT in layers and source.is_dir():

        def skip(directory: str, names: list[str]) -> list[str]:
            top = Path(directory) == source
            return [name for name in names if top and (name in _NOT_CONFIG_SET or name == _LOCAL_SETTINGS_NAME)]

        shutil.copytree(source, target, ignore=skip, dirs_exist_ok=True, symlinks=True)
        _make_dirs_writable(target)
        copied_settings = ws.project / PROJECT_SETTINGS
        if copied_settings.is_symlink() and (host.project / PROJECT_SETTINGS).is_file():
            _copy_file(host.project / PROJECT_SETTINGS, copied_settings)
        copied.append(copied_settings)
    if Layer.LOCAL in layers and (host.project / LOCAL_SETTINGS).is_file():
        target.mkdir(parents=True, exist_ok=True)
        _copy_file(host.project / LOCAL_SETTINGS, ws.project / LOCAL_SETTINGS)
        copied.append(ws.project / LOCAL_SETTINGS)
    replay_user.mkdir(parents=True, exist_ok=True)
    if Layer.USER in layers:
        if (user / USER_SETTINGS).is_file():
            _copy_file(user / USER_SETTINGS, replay_user / USER_SETTINGS)
            copied.append(replay_user / USER_SETTINGS)
        if (user / USER_HOOKS_DIR).is_dir():
            shutil.copytree(user / USER_HOOKS_DIR, replay_user / USER_HOOKS_DIR, dirs_exist_ok=True, symlinks=True)
            _make_dirs_writable(replay_user / USER_HOOKS_DIR)
    for path in copied:
        if path.is_file() and (settings := _load(path)) is not None:
            mapped, pairs = map_paths(settings, host, ws)
            if pairs:
                _dump(path, mapped)
    _dump(replay_user / TRUST_FILE, {"projects": {os.path.realpath(ws.project): {"hasTrustDialogAccepted": True}}})


def _copy_file(src: Path, dst: Path) -> None:
    if dst.is_symlink():
        dst.unlink()
    shutil.copy2(src, dst)


def _make_dirs_writable(directory: Path) -> None:
    for root, dirs, _ in os.walk(directory, followlinks=False):
        for entry in (root, *(os.path.join(root, name) for name in dirs)):
            mode_raw = os.lstat(entry).st_mode
            if not stat.S_ISLNK(mode_raw) and (mode := stat.S_IMODE(mode_raw)) & 0o700 != 0o700:
                os.chmod(entry, mode | 0o700)


def _dump(path: Path, value: Mapping[str, Any]) -> None:
    path.unlink(missing_ok=True)
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def _symlink_parent(root: Path, path: Path) -> bool:
    cur = path.parent
    while cur != root and cur != cur.parent:
        if cur.is_symlink():
            return True
        cur = cur.parent
    return False


@lru_cache(maxsize=16)
def _path_pattern(longest_first: tuple[str, ...]) -> re.Pattern[str]:
    return re.compile(rf"{_PATH_LEFT}(?:{'|'.join(re.escape(p) for p in longest_first)}){_PATH_RIGHT}")


def map_paths(
    settings: dict[str, object], host: Host, ws: Workspace
) -> tuple[dict[str, object], list[tuple[str, str]]]:
    """Rewrite absolute project and home paths in `permissions` and `sandbox` to the replay workspace."""
    places = {host.project: str(ws.project)}
    places.setdefault(host.home, str(ws.home))
    return _mapped(settings, places)


def _mapped(settings: dict[str, object], places: Mapping[Path, str]) -> tuple[dict[str, object], list[tuple[str, str]]]:
    if not any(key in settings for key in PATH_SETTINGS):
        return dict(settings), []
    replacements = {str(path): new for path, new in places.items()}
    pattern = _path_pattern(tuple(sorted(replacements, key=len, reverse=True)))
    pairs: list[tuple[str, str]] = []

    def rewrite(value: object) -> object:
        if isinstance(value, str):
            new = pattern.sub(lambda match: replacements[match.group()], value)
            if new != value:
                pairs.append((value, new))
            return new
        if isinstance(value, list):
            return [rewrite(item) for item in value]
        if isinstance(value, dict):
            return {key: rewrite(item) for key, item in value.items()}
        return value

    return {key: rewrite(value) if key in PATH_SETTINGS else value for key, value in settings.items()}, pairs


def neutralise(ws: Workspace) -> str | None:
    """Strip CONNECTION_KEYS from every replay settings file; return an error string if unsafe or unreadable."""
    for path in _replay_settings(ws):
        rel = path.relative_to(ws.root)
        if _symlink_parent(ws.root, path):
            return f"{rel} in the replay reaches through a symlink"
        try:
            st = os.lstat(path)
        except OSError:
            continue
        is_link = stat.S_ISLNK(st.st_mode)
        if not (stat.S_ISREG(st.st_mode) or (is_link and path.is_file())):
            return f"{rel} in the replay is not a regular file"
        settings = _load(path)
        if settings is None:
            return f"{rel} in the replay is not a JSON object"
        if is_link or any(key in settings for key in CONNECTION_KEYS):
            _dump(path, {key: value for key, value in settings.items() if key not in CONNECTION_KEYS})
    return None


@dataclass(frozen=True)
class ReplayConfig:
    hook_commands: tuple[str, ...]
    sandbox_auto_allow: bool = False


def read_replay_config(ws: Workspace) -> ReplayConfig:
    """Read deduplicated hook commands and merged sandbox auto-allow state from replay settings."""
    project, local, user = _replay_settings(ws)
    files = (MANAGED_SETTINGS, project, local, user)
    loaded = {p: (_load(p) if _check_regular(p) else None) for p in files}
    commands = [cmd for p in files if (s := loaded[p]) is not None for cmd in _hook_commands(s)]

    def sandbox_setting(name: str) -> object:
        for p in (MANAGED_SETTINGS, local, project, user):
            s = loaded[p]
            sandbox = s.get(SANDBOX_KEY) if s is not None else None
            if isinstance(sandbox, dict) and name in sandbox:
                return sandbox[name]
        return _UNSET

    enabled, auto_allow = sandbox_setting("enabled"), sandbox_setting("autoAllowBashIfSandboxed")
    return ReplayConfig(
        tuple(dict.fromkeys(commands)),
        sandbox_auto_allow=enabled is True and (auto_allow is _UNSET or auto_allow is True),
    )
