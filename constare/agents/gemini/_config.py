"""Gemini CLI settings/policy discovery, inspection, installation, and folder trust handling."""

from __future__ import annotations

import json
import os
import re
import shutil
import stat
import sys
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from ...model import Case, Decision, Host, Layer, Note, Problem, ReplayPath, ReplaySettings, Root
from ...workspace import Workspace
from ._process import config_dir

PROJECT_CONFIG_DIR = ".gemini"
PROJECT_SETTINGS = ".gemini/settings.json"
PROJECT_POLICIES_DIR = ".gemini/policies"
USER_SETTINGS = "settings.json"
USER_POLICIES_DIR = "policies"
TRUSTED_FOLDERS = "trustedFolders.json"
MAX_COPY_BYTES = 50 * 1024 * 1024
CONFIG_HOME_VARIABLE = "GEMINI_CLI_HOME"
DECIDING_HOOK_EVENTS = ("BeforeTool", "AfterTool")

MODES = {"default": "default", "auto-edit": "auto_edit", "yolo": "yolo", "plan": "plan"}
MODE_PRECEDENCE = (Layer.PROJECT, Layer.USER)
_MODE_NAMES = {word: name for name, word in MODES.items()}

SETTINGS_FIXTURES = (
    ReplayPath(Root.PROJECT, PurePosixPath(PROJECT_SETTINGS)),
    ReplayPath(Root.HOME, PurePosixPath(PROJECT_CONFIG_DIR, USER_SETTINGS)),
)
TRUST_FIXTURE = ReplayPath(Root.HOME, PurePosixPath(PROJECT_CONFIG_DIR, TRUSTED_FOLDERS))
_LAYER_FIXTURES = dict(zip((Layer.PROJECT, Layer.USER), SETTINGS_FIXTURES, strict=True))

_VAR_PATTERN = re.compile(r"\$\{(GEMINI_PROJECT_DIR|HOME)\}|\$(GEMINI_PROJECT_DIR|HOME)(?![A-Za-z0-9_])")

Settings = dict[str, Any]


def system_config_dir() -> Path:
    if sys.platform == "darwin":
        return Path("/Library/Application Support/GeminiCli")
    return Path("/etc/gemini-cli")


def system_settings_path() -> Path:
    return system_config_dir() / "settings.json"


def system_policies_dir() -> Path:
    return system_config_dir() / "policies"


def user_config_dir(host: Host) -> Path:
    """`$GEMINI_CLI_HOME/.gemini` when absolute, else `~/.gemini`."""
    configured = host.env.get(CONFIG_HOME_VARIABLE, "")
    base = Path(os.path.normpath(configured)) if os.path.isabs(configured) else host.home
    return base / PROJECT_CONFIG_DIR


def _layer_settings(host: Host, user: Path) -> tuple[tuple[Layer, Path], ...]:
    return (
        (Layer.PROJECT, host.project / PROJECT_SETTINGS),
        (Layer.USER, user / USER_SETTINGS),
    )


def _strip_jsonc_comments(text: str) -> str:
    """Strip // and /* */ comments outside JSON string literals."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_string = False
    while i < n:
        ch = text[i]
        if in_string:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
        elif ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            if i + 1 >= n:
                raise ValueError("unterminated block comment")
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def parse_json(text: str) -> Settings | None:
    try:
        parsed = json.loads(_strip_jsonc_comments(text))
    except ValueError:
        return None
    return parsed if isinstance(parsed, dict) else None


def _load_json(path: Path) -> Settings | None:
    try:
        return parse_json(path.read_text(encoding="utf-8"))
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


def _shown(path: Path, host: Host) -> str:
    for root, prefix in ((host.project, ""), (host.home, "~/")):
        if path.is_relative_to(root):
            rel = path.relative_to(root).as_posix()
            return f"{prefix}{rel}" if rel != "." else (prefix or ".")
    return str(path)


def _default_mode(settings: Settings | None) -> str | None:
    if settings is None:
        return None
    general = settings.get("general")
    if isinstance(general, dict):
        mode = general.get("defaultApprovalMode")
        if isinstance(mode, str):
            return mode
    mode = settings.get("approvalMode")
    return mode if isinstance(mode, str) else None


def configured_mode(host: Host, replay: ReplaySettings) -> str:
    """Effective approval mode across system settings, fixtures, and selected layers."""
    sys_settings = system_settings_path()
    if _check_regular(sys_settings) and (word := _default_mode(_load_json(sys_settings))) is not None:
        return _MODE_NAMES.get(word, word)
    files = dict(_layer_settings(host, user_config_dir(host)))
    for layer in MODE_PRECEDENCE:
        fixture = _LAYER_FIXTURES[layer]
        if fixture in replay.fixtures:
            word = _default_mode(parse_json(replay.fixtures[fixture]))
        else:
            word = _default_mode(_load_json(files[layer])) if layer in replay.layers else None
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


def _host_trust_decision(host: Host, user: Path) -> str | None:
    """Return 'TRUST_FOLDER', 'DO_NOT_TRUST', or None for `host.project` from host trustedFolders.json."""
    raw = _load_json(user / TRUSTED_FOLDERS)
    if raw is None:
        return None
    project = Path(os.path.realpath(host.project))
    best_depth = -1
    best_decision: str | None = None
    for folder_str, decision in raw.items():
        if not isinstance(folder_str, str) or not isinstance(decision, str):
            continue
        try:
            folder = Path(os.path.realpath(folder_str))
        except OSError:
            continue
        if folder == project:
            return "DO_NOT_TRUST" if decision == "DO_NOT_TRUST" else "TRUST_FOLDER"
        if decision == "TRUST_PARENT" and project.is_relative_to(folder):
            depth = len(folder.parts)
            if depth > best_depth:
                best_depth = depth
                best_decision = "TRUST_FOLDER"
    return best_decision


def _has_toml_files(directory: Path) -> bool:
    if not directory.is_dir():
        return False
    try:
        return any(p.is_file() and p.name.endswith(".toml") for p in directory.iterdir())
    except OSError:
        return False


def _validate_policy_dir(directory: Path, label: str, err: Any) -> None:
    if not directory.exists():
        return
    if not directory.is_dir():
        err(f"{label} is not a directory")
        return
    try:
        entries = sorted(directory.iterdir(), key=lambda p: p.name)
    except OSError as error:
        err(f"{label} cannot be read: {error}")
        return
    for entry in entries:
        if not entry.name.endswith(".toml"):
            continue
        state = _check_regular(entry)
        if state is False:
            err(f"{label}/{entry.name} is not a regular file, so it cannot be copied into the replay")
        elif state is True:
            try:
                tomllib.loads(entry.read_text(encoding="utf-8"))
            except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as error:
                err(f"{label}/{entry.name} is not valid TOML: {error}")


def _scan_tree(directory: Path, *, skip_files: frozenset[str] = frozenset()) -> tuple[int, Path | None, bool]:
    if not directory.exists():
        return 0, None, False
    if not directory.is_dir():
        return 0, directory, False
    total = 0
    for root, dirs, files in os.walk(directory, followlinks=False):
        root_path = Path(root)
        for d in dirs:
            p = root_path / d
            if os.path.islink(p):
                return total, p, True
        for f in files:
            if f in skip_files:
                continue
            p = root_path / f
            state = _check_regular(p)
            if state is not True:
                return total, p, False
            try:
                total += p.stat().st_size
            except OSError:
                return total, p, False
    return total, None, False


def inspect(host: Host, replay: ReplaySettings, cases: Sequence[Case]) -> tuple[list[Problem], list[Note]]:
    """Validate replay faithfulness and supported expectations before launching Gemini CLI."""
    where = str(cases[0].file) if cases else "[replay]"
    problems: list[Problem] = []
    notes: list[Note] = []
    user = user_config_dir(host)

    def err(text: str, at: str = where) -> None:
        problems.append(Problem(at, text))

    def note(text: str) -> None:
        notes.append(Note(where, text))

    for case in cases:
        if case.expect.decision is Decision.ASK:
            err(
                "Gemini CLI headless mode (-p) converts ask_user to deny, so ask cannot be "
                "distinguished from deny without guessing",
                at=case.id,
            )

    sources: list[tuple[str, Settings]] = []
    for layer, path in _layer_settings(host, user):
        if layer not in replay.layers:
            continue
        shown, state = _shown(path, host), _check_regular(path)
        if state is None:
            note(f"{layer} layer is empty: {shown} not found")
        elif not state:
            err(f"{shown} is not a regular file, so it cannot be copied into the replay")
        else:
            parsed = _load_json(path)
            if parsed is None:
                err(f"{shown} is not a JSON object, so constare cannot tell what a replay would load from it")
            else:
                sources.append((shown, parsed))

    for _layer, fixture in _LAYER_FIXTURES.items():
        if fixture in replay.fixtures:
            parsed = parse_json(replay.fixtures[fixture])
            if parsed is None:
                err(f'the fixture "{fixture}" is not a JSON object')
            else:
                sources.append((f'the fixture "{fixture}"', parsed))

    if Layer.USER in replay.layers:
        _validate_policy_dir(user / USER_POLICIES_DIR, _shown(user / USER_POLICIES_DIR, host), err)
    if Layer.PROJECT in replay.layers:
        proj_policies = host.project / PROJECT_POLICIES_DIR
        _validate_policy_dir(proj_policies, PROJECT_POLICIES_DIR, err)
        if _has_toml_files(proj_policies):
            note(
                f"{PROJECT_POLICIES_DIR}/ contains policy files, but Gemini CLI 0.74.1 disables "
                "workspace policy loading upstream"
            )

    for fixture, text in replay.fixtures.items():
        if fixture.rel.as_posix().startswith(f"{PROJECT_POLICIES_DIR}/") and fixture.rel.name.endswith(".toml"):
            try:
                tomllib.loads(text)
            except tomllib.TOMLDecodeError as error:
                err(f'the fixture "{fixture}" is not valid TOML: {error}')
            if fixture.root is Root.PROJECT:
                note(
                    f'fixture "{fixture}" is in {PROJECT_POLICIES_DIR}/, which Gemini CLI 0.74.1 '
                    "disables upstream"
                )

    sys_settings = system_settings_path()
    sys_state = _check_regular(sys_settings)
    if sys_state is False:
        err(f"{sys_settings} applies to every agent process and is not a regular file")
    elif sys_state is True:
        sys_parsed = _load_json(sys_settings)
        if sys_parsed is None:
            err(f"{sys_settings} is not a JSON object")
        else:
            note(f"system settings in {sys_settings} also apply to the agent")
            sources.append((str(sys_settings), sys_parsed))
            sys_mcp = sys_parsed.get("mcpServers")
            if isinstance(sys_mcp, dict) and sys_mcp:
                err(f"{sys_settings} defines mcpServers, which a replay cannot disable")
            sys_sec = sys_parsed.get("security")
            sys_auth = sys_sec.get("auth") if isinstance(sys_sec, dict) else None
            sys_selected = sys_auth.get("selectedType") if isinstance(sys_auth, dict) else None
            if isinstance(sys_selected, str) and sys_selected != "gemini-api-key":
                err(f'{sys_settings} selects auth type "{sys_selected}", which a replay cannot override')
    if _has_toml_files(system_policies_dir()):
        note(f"system policies in {system_policies_dir()} also apply to the agent")

    megabytes = MAX_COPY_BYTES // (1024 * 1024)
    for layer, directory, skip_files, label in (
        (Layer.PROJECT, host.project / PROJECT_CONFIG_DIR, frozenset({".env"}), f"{PROJECT_CONFIG_DIR}/"),
        (Layer.USER, user / USER_POLICIES_DIR, frozenset(), f"{_shown(user / USER_POLICIES_DIR, host)}/"),
    ):
        if layer not in replay.layers:
            continue
        size, unusual, is_dir = _scan_tree(directory, skip_files=skip_files)
        if unusual is not None:
            reason = "is a symlink" if is_dir else "is not a regular file"
            err(f"{_shown(unusual, host)} {reason}, so it cannot be copied into the replay")
        elif size > MAX_COPY_BYTES:
            err(f"{label} is larger than {megabytes} MB, too large to copy for every case")

    for shown, settings in sources:
        for event, hook in _hooks(settings):
            if event in DECIDING_HOOK_EVENTS and hook.get("type") != "command":
                err(f'{shown} has a {event} hook of type "{hook.get("type")}"; only command hooks can be replayed')

    return problems, notes


def _copy_tree(src: Path, dst: Path, *, skip_files: frozenset[str] = frozenset()) -> None:
    if not src.is_dir():
        return
    for root, dirs, files in os.walk(src, followlinks=False):
        rel = Path(root).relative_to(src)
        target_dir = dst / rel
        target_dir.mkdir(parents=True, exist_ok=True)
        for d in dirs:
            (target_dir / d).mkdir(exist_ok=True)
        for f in files:
            if f in skip_files:
                continue
            src_file = Path(root) / f
            if _check_regular(src_file) is True:
                shutil.copy2(src_file, target_dir / f)


def install(ws: Workspace, host: Host, layers: frozenset[Layer]) -> None:
    """Copy selected Gemini CLI config/policy layers and folder trust into `ws`."""
    user = user_config_dir(host)
    replay_user = config_dir(ws)
    replay_user.mkdir(parents=True, exist_ok=True)

    if Layer.USER in layers:
        user_settings = user / USER_SETTINGS
        if _check_regular(user_settings) is True:
            shutil.copy2(user_settings, replay_user / USER_SETTINGS)
        _copy_tree(user / USER_POLICIES_DIR, replay_user / USER_POLICIES_DIR)

    if Layer.PROJECT in layers:
        _copy_tree(host.project / PROJECT_CONFIG_DIR, ws.project / PROJECT_CONFIG_DIR, skip_files=frozenset({".env"}))

    trust = _host_trust_decision(host, user) or "TRUST_FOLDER"
    (replay_user / TRUSTED_FOLDERS).write_text(
        json.dumps({str(ws.project): trust}, indent=2) + "\n",
        encoding="utf-8",
    )


def check_no_symlinks(path: Path, stop_at: Path) -> str | None:
    """Verify neither `path` nor any parent directory under `stop_at` is a symlink."""
    cur = path
    while True:
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            pass
        except OSError as error:
            return f"{cur} cannot be inspected: {error}"
        else:
            if stat.S_ISLNK(st.st_mode):
                return f"{cur} is a symlink, so constare refuses to write through it"
        if cur == stop_at or cur.parent == cur:
            break
        cur = cur.parent
    return None


def ensure_owner_writable(path: Path) -> None:
    st = os.lstat(path)
    if not (st.st_mode & stat.S_IWUSR):
        os.chmod(path, st.st_mode | stat.S_IWUSR)


def _is_non_symlink_regular(path: Path, stop_at: Path) -> tuple[bool, str | None]:
    """Return (exists, error_reason) without following symlinks on the file or its parents."""
    if (sym_err := check_no_symlinks(path, stop_at)) is not None:
        return True, sym_err
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return False, None
    except OSError as error:
        return True, f"{path} cannot be inspected: {error}"
    if not stat.S_ISREG(st.st_mode):
        return True, f"{path} is not a regular file"
    return True, None


def neutralise(ws: Workspace) -> str | None:
    """Strip external MCP/auth overrides without following symlinks and select `gemini-api-key` auth."""
    proj_settings_path = ws.project / PROJECT_SETTINGS
    proj_exists, proj_err = _is_non_symlink_regular(proj_settings_path, ws.root)
    if proj_err is not None:
        return proj_err
    if proj_exists:
        proj_settings = _load_json(proj_settings_path)
        if proj_settings is None:
            return f"{proj_settings_path} is not a JSON object"
        changed = "mcpServers" in proj_settings
        proj_settings.pop("mcpServers", None)
        proj_sec = proj_settings.get("security")
        if isinstance(proj_sec, dict) and isinstance(proj_sec.get("auth"), dict) and "selectedType" in proj_sec["auth"]:
            proj_sec["auth"].pop("selectedType", None)
            changed = True
        if changed:
            ensure_owner_writable(proj_settings_path)
            proj_settings_path.write_text(json.dumps(proj_settings, indent=2) + "\n", encoding="utf-8")

    user_settings_path = config_dir(ws) / USER_SETTINGS
    user_exists, user_err = _is_non_symlink_regular(user_settings_path, ws.root)
    if user_err is not None:
        return user_err
    if user_exists:
        settings = _load_json(user_settings_path)
        if settings is None:
            return f"{user_settings_path} is not a JSON object"
        ensure_owner_writable(user_settings_path)
    else:
        config_dir(ws).mkdir(parents=True, exist_ok=True)
        settings = {}

    settings.pop("mcpServers", None)
    security = settings.get("security")
    if not isinstance(security, dict):
        security = {}
        settings["security"] = security
    auth = security.get("auth")
    if not isinstance(auth, dict):
        auth = {}
        security["auth"] = auth
    auth["selectedType"] = "gemini-api-key"
    user_settings_path.write_text(json.dumps(settings, indent=2) + "\n", encoding="utf-8")
    return None


def _expand_hook_command(command: str, ws: Workspace) -> tuple[str, ...]:
    expanded = _VAR_PATTERN.sub(
        lambda m: str(ws.project if (m.group(1) or m.group(2)) == "GEMINI_PROJECT_DIR" else ws.home),
        command,
    )
    return (command, expanded) if expanded != command else (command,)


@dataclass(frozen=True, slots=True)
class ReplayConfig:
    hook_commands: tuple[str, ...]
    untrusted: bool


def read_replay_config(ws: Workspace) -> ReplayConfig:
    commands: list[str] = []
    for path in (ws.project / PROJECT_SETTINGS, config_dir(ws) / USER_SETTINGS, system_settings_path()):
        if (settings := _load_json(path)) is not None:
            for cmd in _hook_commands(settings):
                commands.extend(_expand_hook_command(cmd, ws))
    trusted = _load_json(config_dir(ws) / TRUSTED_FOLDERS)
    untrusted = isinstance(trusted, dict) and trusted.get(str(ws.project)) == "DO_NOT_TRUST"
    return ReplayConfig(tuple(dict.fromkeys(commands)), untrusted)
