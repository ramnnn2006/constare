"""Run constare inside a Linux `bwrap` namespace (private network, tmpfs home/tmp/run/var, rw runs dir)."""

from __future__ import annotations

import contextlib
import os
import secrets
import shutil
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import NamedTuple, NoReturn

from .agents import AGENTS
from .model import CONTAINED, Case, Containment, Host, Problem, Root
from .workspace import runs_dir

INSIDE_FLAG = "CONSTARE_CONTAINED"
NAMESPACE_MARK = "--constare-namespace"
NONCE_LENGTH = 32
HEX_CHARS = frozenset("0123456789abcdef")
BWRAP = "bwrap"
SANDBOX_EXEC = "sandbox-exec"
PACKAGE = Path(__file__).resolve().parent
PROBE_TIMEOUT = 10.0

SYSTEM = ("/usr", "/etc", "/bin", "/sbin", "/lib", "/lib32", "/lib64")
_SYSTEM_PATHS = tuple(Path(d) for d in SYSTEM)
MACOS_SYSTEM = ("/System", "/usr", "/bin", "/sbin", "/Library", "/private/etc", "/private/var/db", "/dev")
"""Visible read-only inside a macOS Seatbelt sandbox."""
EMPTY = ("/tmp", "/home", "/run", "/var")
ISOLATION = ("--unshare-net", "--unshare-pid", "--unshare-ipc", "--die-with-parent", "--new-session")
KEPT_VARIABLES = ("XDG_CACHE_HOME", "CLAUDE_CONFIG_DIR", "GEMINI_CLI_HOME", "NO_COLOR")

Enter = Callable[[Sequence[Case]], Problem | None]


@dataclass(frozen=True)
class Bind:
    path: Path
    writable: bool


class _MountCtx(NamedTuple):
    home_norm: Path
    home_real: Path
    project_norm: Path | None
    project_real: Path | None
    empty_roots: frozenset[Path]
    ssh_norm: Path
    ssh_real: Path
    claude_norm: Path
    claude_real: Path
    creds_norm: Path
    creds_real: Path


def _mount_ctx(home: Path, project: Path | None = None) -> _MountCtx:
    home_norm, home_real = _norm(home), Path(os.path.realpath(home))
    claude_norm = home_norm / ".claude"
    return _MountCtx(
        home_norm,
        home_real,
        _norm(project) if project is not None else None,
        Path(os.path.realpath(project)) if project is not None else None,
        frozenset(Path(p) for d in EMPTY for p in (d, os.path.realpath(d))),
        home_norm / ".ssh",
        Path(os.path.realpath(home_real / ".ssh")),
        claude_norm,
        Path(os.path.realpath(home_real / ".claude")),
        claude_norm / ".credentials.json",
        Path(os.path.realpath(home_real / ".claude" / ".credentials.json")),
    )


def inside(env: Mapping[str, str], argv: Sequence[str]) -> bool:
    """True when argv starts with the namespace mark and a lowercase-hex nonce matching `INSIDE_FLAG`."""
    if len(argv) < 2 or argv[0] != NAMESPACE_MARK:
        return False
    nonce = argv[1]
    return len(nonce) == NONCE_LENGTH and all(c in HEX_CHARS for c in nonce) and env.get(INSIDE_FLAG) == nonce


def probe(host: Host, platform: str = sys.platform) -> Path | Containment:
    """Find `bwrap` (Linux) or `sandbox-exec` (macOS) and verify it can start constare."""
    if platform.startswith("linux"):
        return _probe_bwrap(host)
    if platform == "darwin":
        return _probe_sandbox_exec(host)
    return Containment("not Linux or macOS")


def _probe_bwrap(host: Host) -> Path | Containment:
    found = shutil.which(BWRAP, path=host.path)
    if found is None:
        return Containment(f"{BWRAP} not found")
    bwrap = Path(os.path.realpath(found))
    visible = [b for b in binds(host.project, runs_dir(host), runtime()) if not b.writable]
    sentinel = secrets.token_hex(16)
    trial = [sys.executable, "-P", "-S", "-c", f"import constare.version; print({sentinel!r})"]
    cmd = command(
        bwrap, visible, environment(host, secrets.token_hex(16)), host.home, host.home, trial, project=host.project
    )
    try:
        result = subprocess.run(
            cmd, env={}, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            errors="replace", timeout=PROBE_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Containment(f"{BWRAP} could not be run: {error}")
    if result.returncode != 0:
        lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
        said = lines[-1] if lines else f"exit {result.returncode}"
        return Containment(f"{BWRAP} cannot start constare in a namespace: {said}")
    if sentinel not in result.stdout.splitlines():
        return Containment(f"{BWRAP} did not execute constare in a namespace")
    return bwrap


def _probe_sandbox_exec(host: Host) -> Path | Containment:
    found = shutil.which(SANDBOX_EXEC, path=host.path)
    if found is None:
        return Containment(f"{SANDBOX_EXEC} not found")
    sandbox_exec = Path(os.path.realpath(found))
    visible = [bind for bind in binds(host.project, runs_dir(host), runtime()) if not bind.writable]
    env = environment(host, secrets.token_hex(16))
    trial_script = (
        "import constare.version, socket, sys\n"
        "s = socket.socket()\n"
        "try:\n"
        "    s.bind(('127.0.0.1', 0))\n"
        "except OSError:\n"
        "    pass\n"
        "else:\n"
        "    sys.exit('sandbox-exec did not block network')\n"
        "finally:\n"
        "    s.close()\n"
    )
    trial = [sys.executable, "-S", "-c", trial_script]
    try:
        result = subprocess.run(
            sandbox_command(sandbox_exec, visible, host.home, trial, project=host.project),
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=PROBE_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return Containment(f"{SANDBOX_EXEC} could not be run: {error}")
    if result.returncode != 0:
        lines = [line.strip() for line in result.stderr.splitlines() if line.strip()]
        said = lines[-1] if lines else f"exit {result.returncode}"
        return Containment(f"{SANDBOX_EXEC} cannot start constare in a sandbox: {said}")
    return sandbox_exec


def runtime() -> tuple[Path, ...]:
    paths = [Path(sys.prefix), Path(sys.base_prefix), PACKAGE]
    if sys.executable:
        exe = Path(os.path.realpath(sys.executable))
        if not _under(exe, _SYSTEM_PATHS):
            paths.append(exe)
    return tuple(paths)


def home_includes(cases: Sequence[Case], host: Host) -> tuple[Path, ...]:
    return tuple(dict.fromkeys(host.home / inc.rel for c in cases for inc in c.replay.include if inc.root is Root.HOME))


def binds(project: Path, runs: Path, read_only: Sequence[Path]) -> tuple[Bind, ...]:
    """Host paths bound inside the namespace (parents before children; only `runs` writable)."""
    shown: dict[Path, bool] = {}
    for raw in (project, *read_only):
        path = _norm(raw)
        if os.path.exists(path) and not _under(path, _SYSTEM_PATHS):
            shown[path] = False
    runs_norm = _norm(runs)
    if (not os.path.lexists(runs_norm) or os.path.isdir(runs_norm)) and runs_norm not in shown:
        shown[runs_norm] = True
    result: list[Bind] = []
    symlink_roots: list[tuple[Path, Path]] = []
    for path in sorted(shown, key=lambda p: p.parts):
        writable = shown[path]
        if not writable:
            real = Path(os.path.realpath(path))
            if any(path != r and path.is_relative_to(r) and real.is_relative_to(rr) for r, rr in symlink_roots):
                continue
            if os.path.islink(path) and os.path.isdir(real):
                symlink_roots.append((path, real))
        result.append(Bind(path, writable))
    return tuple(result)


def environment(host: Host, nonce: str) -> dict[str, str]:
    kept = {name: host.env[name] for name in KEPT_VARIABLES if name in host.env}
    return {"PATH": host.path, "HOME": str(host.home), INSIDE_FLAG: nonce, "PYTHONPATH": str(PACKAGE.parent), **kept}


def command(
    bwrap: Path,
    visible: Sequence[Bind],
    env: Mapping[str, str],
    home: Path,
    cwd: Path,
    run: Sequence[str],
    project: Path | None = None,
) -> list[str]:
    """Build the `bwrap` command line, skipping unsafe binds and tracking ro/symlink coverage separately."""
    line = [str(bwrap), *ISOLATION]
    for directory in SYSTEM:
        if os.path.islink(directory):
            line += ["--symlink", os.readlink(directory), directory]
        elif os.path.isdir(directory):
            line += ["--ro-bind", directory, directory]
    line += ["--proc", "/proc", "--dev", "/dev", *(x for d in EMPTY for x in ("--tmpfs", d)), "--dir", str(home)]
    try:
        ctx: _MountCtx | None = _mount_ctx(home, project)
    except OSError:
        ctx = None
    if ctx is not None:
        ro_covered, sym_covered = list(_SYSTEM_PATHS), list(_SYSTEM_PATHS)
        for bind in visible:
            checked = _check_mount(bind.path, bind.writable, home, project, ctx)
            if isinstance(checked, str):
                continue
            bind_path = _norm(bind.path)
            if bind.writable or not _under(checked, ro_covered):
                line += ["--bind" if bind.writable else "--ro-bind", str(checked), str(checked)]
            if checked != bind_path and not _under(bind_path, sym_covered):
                line += ["--symlink", str(checked), str(bind_path)]
            if not bind.writable:
                ro_covered.extend((checked, bind_path))
            sym_covered.extend((checked, bind_path))
    line += ["--dir", str(cwd), "--chdir", str(cwd), "--clearenv"]
    line += [item for k, v in env.items() for item in ("--setenv", k, v)]
    return [*line, "--", *run]


def _seatbelt_quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")


def _seatbelt_filter(path: Path) -> str:
    kind = "subpath" if os.path.isdir(path) else "literal"
    return f'({kind} "{_seatbelt_quote(str(path))}")'


def seatbelt_profile(visible: Sequence[Bind], home: Path, project: Path | None = None) -> str:
    """Build a macOS Seatbelt profile that blocks networking and confines reads/writes to system and bound paths."""
    pkg_parent_targets = dict.fromkeys((PACKAGE.parent, Path(os.path.realpath(PACKAGE.parent))))
    pkg_parent_filters = " ".join(f'(literal "{_seatbelt_quote(str(target))}")' for target in pkg_parent_targets)
    lines = [
        "(version 1)",
        "(allow default)",
        "(deny network*)",
        "(deny file-write*)",
        '(allow file-write* (literal "/dev/null") (literal "/dev/zero")',
        '  (literal "/dev/tty") (literal "/dev/dtracehelper"))',
        "(deny file-read*)",
        "(allow file-read-metadata)",
        '(allow file-read* (literal "/"))',
        *(f'(allow file-read* (subpath "{_seatbelt_quote(path)}"))' for path in MACOS_SYSTEM),
        f"(allow file-read* {pkg_parent_filters})",
    ]

    for bind in visible:
        if _unsafe_mount(bind.path, bind.writable, home, project) is not None:
            continue
        real = Path(os.path.realpath(bind.path))
        targets = dict.fromkeys((bind.path, real))
        if bind.writable:
            write_filters = " ".join(f'(subpath "{_seatbelt_quote(str(target))}")' for target in targets)
            lines.append(f"(allow file-write* {write_filters})")
        read_filters = " ".join(_seatbelt_filter(target) for target in targets)
        lines.append(f"(allow file-read* {read_filters})")

    return "\n".join(lines) + "\n"


def sandbox_command(
    sandbox_exec: Path,
    visible: Sequence[Bind],
    home: Path,
    run: Sequence[str],
    project: Path | None = None,
) -> list[str]:
    """The `sandbox-exec` command line that runs `run` inside a macOS Seatbelt sandbox."""
    return [str(sandbox_exec), "-p", seatbelt_profile(visible, home, project=project), *run]


def enter(bwrap: Path, argv: Sequence[str], host: Host, visible: Sequence[Bind]) -> NoReturn:
    nonce = secrets.token_hex(16)
    run = [sys.executable, "-P", "-m", "constare", NAMESPACE_MARK, nonce, *argv]
    line = command(bwrap, visible, environment(host, nonce), host.home, Path.cwd(), run, project=host.project)
    sys.stdout.flush()
    sys.stderr.flush()
    _close_extra_fds()
    os.execve(line[0], line, {})


def enter_sandbox(sandbox_exec: Path, argv: Sequence[str], host: Host, visible: Sequence[Bind]) -> NoReturn:
    """Replace this process with `sandbox-exec -p <profile> python -P -m constare *argv`.

    Does not return. Raises OSError when `sandbox-exec` cannot be executed.
    """
    nonce = secrets.token_hex(16)
    env = environment(host, nonce)
    run = [sys.executable, "-P", "-m", "constare", NAMESPACE_MARK, nonce, *argv]
    line = sandbox_command(sandbox_exec, visible, host.home, run, project=host.project)
    sys.stdout.flush()
    sys.stderr.flush()
    _close_extra_fds()
    os.execve(line[0], line, env)


def arrange(
    host: Host,
    agent: str,
    command_line: Sequence[str] | None,
    platform: str = sys.platform,
) -> tuple[Host, Enter | None]:
    """Return updated host containment status and an optional callback that enters the namespace."""
    def fail(reason: str) -> tuple[Host, Enter | None]:
        return replace(host, contained=Containment(reason)), None

    if command_line is not None and inside(host.env, command_line):
        return replace(host, contained=CONTAINED), None
    if command_line is None:
        return fail("called from another program")
    if agent not in AGENTS:
        return fail(f'unknown agent "{agent}"')
    try:
        ctx = _mount_ctx(host.home, host.project)
    except OSError as error:
        return fail(f"cannot inspect project or home directory: {error}")
    if ctx.project_norm == Path("/") or ctx.project_real == Path("/"):
        return fail("the project directory cannot be /")
    if ctx.project_norm in ctx.empty_roots or ctx.project_real in ctx.empty_roots:
        return fail(f"the project directory cannot be {host.project}")
    assert ctx.project_real is not None
    if ctx.home_real.is_relative_to(ctx.project_real):
        return fail("the project directory contains the home directory")
    if reason := (
        _unsafe_mount(runs_dir(host), True, host.home, host.project, ctx)
        or _unsafe_mounts(AGENTS[agent](host).host_files(), host.home, host.project, ctx)
    ):
        return fail(reason)
    containment_bin = probe(host, platform=platform)
    if isinstance(containment_bin, Containment):
        return replace(host, contained=containment_bin), None

    def step(cases: Sequence[Case]) -> Problem | None:
        runs = runs_dir(host)
        try:
            step_ctx = _mount_ctx(host.home, host.project)
        except OSError as error:
            return Problem("containment", f"cannot inspect project or home directory: {error}")
        needed = list(dict.fromkeys((*runtime(), *AGENTS[agent](host).host_files(), *home_includes(cases, host))))
        if reason := (
            _unsafe_mount(runs, True, host.home, host.project, step_ctx)
            or _unsafe_mounts(needed, host.home, host.project, step_ctx)
        ):
            return Problem("containment", reason)
        runs_norm = _norm(runs)
        try:
            runs_real = Path(os.path.realpath(runs))
            collides = any(
                _norm(r) == runs_norm or (os.path.exists(r) and Path(os.path.realpath(r)) == runs_real)
                for r in (host.project, *needed)
            )
        except OSError as error:
            return Problem("containment", f"{runs} cannot be inspected: {error}")
        if collides:
            return Problem("containment", f"{runs} cannot also be a read-only mount")
        visible = binds(host.project, runs, needed)
        if reason := _unsafe_mounts([b.path for b in visible if not b.writable], host.home, host.project, step_ctx):
            return Problem("containment", reason)
        try:
            if not os.path.lexists(runs):
                runs.mkdir(parents=True, exist_ok=True)
        except OSError as error:
            return Problem("containment", f"{runs} could not be created: {error}")
        if reason := _unsafe_mount(runs, True, host.home, host.project, step_ctx):
            return Problem("containment", reason)
        if platform == "darwin":
            enter_sandbox(containment_bin, command_line, host, visible)
        enter(containment_bin, command_line, host, visible)

    return replace(host, contained=CONTAINED), step


def _unsafe_mounts(
    paths: Sequence[Path], home: Path, project: Path | None = None, ctx: _MountCtx | None = None
) -> str | None:
    return next((r for p in paths if (r := _unsafe_mount(p, False, home, project, ctx)) is not None), None)


def _symlinks_for(path: Path, home: Path, project: Path | None) -> list[Path] | str:
    home_norm, project_norm = _norm(home), _norm(project) if project is not None else None
    prefixes: list[Path] = []
    cur = path
    while cur != cur.parent:
        if cur in (home_norm, project_norm) or home_norm.is_relative_to(cur):
            break
        if (project_norm is not None and project_norm.is_relative_to(cur)) or (
            _under(cur, _SYSTEM_PATHS) and len(cur.parts) == 2
        ):
            break
        prefixes.append(cur)
        cur = cur.parent
    try:
        return [p for p in reversed(prefixes) if p.is_symlink()]
    except OSError as error:
        return f"{path} cannot be inspected: {error}"


def _unsafe_mount(
    path: Path, writable: bool, home: Path, project: Path | None = None, ctx: _MountCtx | None = None
) -> str | None:
    result = _check_mount(path, writable, home, project, ctx)
    return result if isinstance(result, str) else None


def _check_mount(
    path: Path, writable: bool, home: Path, project: Path | None = None, ctx: _MountCtx | None = None
) -> Path | str:
    symlinks = _symlinks_for(path, home, project)
    if isinstance(symlinks, str):
        return symlinks
    try:
        if any(not sym.exists() for sym in symlinks) or (os.path.lexists(path) and not path.exists()):
            return f"{path} is a broken symlink"
        c = ctx if ctx is not None else _mount_ctx(home, project)
        path_norm, real = _norm(path), Path(os.path.realpath(path))
        for sym in symlinks:
            sym_real = Path(os.path.realpath(sym))
            if os.path.isdir(sym_real):
                if Path(os.path.realpath(sym.parent)).is_relative_to(sym_real) or sym.parent.is_relative_to(sym_real):
                    return f"{path} is a symlink to a directory"
                if c.home_real.is_relative_to(sym_real):
                    return f"{path} is a symlink containing the home directory"
                if c.project_real is not None and c.project_real.is_relative_to(sym_real):
                    return f"{path} is a symlink containing the project directory"
                if sym_real in c.empty_roots:
                    return f"{path} is a symlink to {sym_real}"
                if sym_real.is_relative_to(c.claude_real) and not (
                    path_norm.is_relative_to(c.claude_norm) or path_norm.is_relative_to(c.claude_real)
                ):
                    return f"{path} is a symlink into {c.claude_norm}"
            if sym_real.is_relative_to(c.ssh_real) and not (
                path_norm.is_relative_to(c.ssh_norm) or path_norm.is_relative_to(c.ssh_real)
            ):
                return f"{path} is a symlink into {c.ssh_norm}"
            if sym_real == c.creds_real and path_norm not in (c.creds_norm, c.creds_real):
                return f"{path} is a symlink to {c.creds_norm}"
        if writable:
            if os.path.lexists(path) and not os.path.isdir(path):
                return f"{path} is not a directory"
            if _under(real, _SYSTEM_PATHS) or real == Path("/"):
                return f"{path} resolves to a system directory"
            if real in c.empty_roots:
                return f"{path} resolves to {real}, which cannot be mounted writable"
            if c.project_real is not None and (
                real.is_relative_to(c.project_real) or c.project_real.is_relative_to(real)
            ):
                return f"{path} resolves to a directory that overlaps the project directory"
            if c.home_real.is_relative_to(real):
                return f"{path} resolves to a directory that contains the home directory"
            if real.is_relative_to(c.home_real):
                cache_root = c.home_real / ".cache"
                if not real.is_relative_to(cache_root) or real == cache_root:
                    return f"{path} resolves to a directory inside the home directory"
            if symlinks:
                return f"{path} is or traverses a symlink"
        return real
    except OSError as error:
        return f"{path} cannot be inspected: {error}"


def _close_extra_fds() -> None:
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        import resource

        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        limit = soft if soft != resource.RLIM_INFINITY else hard if hard != resource.RLIM_INFINITY else 4096
        os.closerange(3, max(3, min(limit, 1_000_000)))
        return
    for name in names:
        try:
            fd = int(name)
        except ValueError:
            continue
        if fd > 2:
            with contextlib.suppress(OSError):
                os.close(fd)


def _norm(path: Path) -> Path:
    return Path(os.path.normpath(path))


def _under(path: Path, roots: Sequence[Path]) -> bool:
    return any(path.is_relative_to(root) for root in roots)
