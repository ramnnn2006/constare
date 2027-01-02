"""Per-case replay workspaces, flock-owned invocation directories, and symlink-safe furnishing."""

from __future__ import annotations

import contextlib
import errno
import os
import re
import shutil
import stat
import tempfile
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from .model import Case, Edit, Host, Read, ReplayPath, Root, SourcePath

CACHE_VARIABLE = "XDG_CACHE_HOME"
RUNS_DIR_NAME = "runs"
LOCK_NAME = ".lock"
PLACEHOLDER_CONTENT = "constare\n"
MAX_SLUG = 48
_PLACEHOLDER = re.compile(r"\{(project|home|outside)\}")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


@dataclass(frozen=True)
class Workspace:
    root: Path
    project: Path
    home: Path
    outside: Path
    private: Path

    def root_for(self, root: Root) -> Path:
        return self.project if root is Root.PROJECT else self.home if root is Root.HOME else self.outside

    def resolve(self, p: ReplayPath) -> Path:
        return self.root_for(p.root) / p.rel

    def render(self, command: str) -> str:
        if "{" not in command:
            return command
        roots = {"project": str(self.project), "home": str(self.home), "outside": str(self.outside)}
        return _PLACEHOLDER.sub(lambda match: roots[match.group(1)], command)

    def exists(self, paths: Iterable[ReplayPath]) -> Mapping[ReplayPath, bool]:
        """Return `lexists` for each path, treating symlinked parents as absent."""
        found: dict[ReplayPath, bool] = {}
        checked_dirs: dict[str, bool] = {}
        for p in paths:
            cur = str(self.root_for(p.root))
            parts = p.rel.parts
            blocked = False
            for part in parts[:-1]:
                cur = os.path.join(cur, part)
                is_link = checked_dirs.get(cur)
                if is_link is None:
                    is_link = checked_dirs[cur] = os.path.islink(cur)
                if is_link:
                    blocked = True
                    break
            found[p] = False if blocked else os.path.lexists(os.path.join(cur, parts[-1]) if parts else cur)
        return found


def runs_dir(host: Host) -> Path:
    cache = host.env.get(CACHE_VARIABLE, "")
    base = Path(cache) if os.path.isabs(cache) else host.home / ".cache"
    return base / "constare" / RUNS_DIR_NAME


class Runs:
    """Invocation directory locked via `<dir>/.lock`; dead siblings are swept on entry."""

    directory: Path

    def __init__(self, host: Host, keep: bool) -> None:
        self._parent = runs_dir(host)
        self._keep = keep
        self._lock: int | None = None

    def __enter__(self) -> Runs:
        if self._lock is not None:
            raise RuntimeError("Runs is already entered")
        _require_fcntl()
        try:
            self._parent.mkdir(parents=True, exist_ok=True)
            entering = _open_lock(self._parent / LOCK_NAME, create=True)
        except OSError as e:
            raise OSError(e.errno, f"containment: {self._parent} could not be created: {e.strerror}", self._parent) from None
        try:
            _flock(entering)
            with os.scandir(self._parent) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        _delete_if_dead(Path(entry.path))
            self.directory = Path(tempfile.mkdtemp(prefix="run-", dir=self._parent)).resolve()
            lock_fd: int | None = None
            try:
                lock_fd = _open_lock(self.directory / LOCK_NAME, create=True)
                _flock(lock_fd)
            except OSError as e:
                if lock_fd is not None:
                    os.close(lock_fd)
                with contextlib.suppress(OSError):
                    _rmtree(self.directory)
                raise OSError(e.errno, f"containment: {self.directory / LOCK_NAME} could not be locked: {e.strerror}", self.directory / LOCK_NAME) from None
            except BaseException:
                if lock_fd is not None:
                    os.close(lock_fd)
                with contextlib.suppress(OSError):
                    _rmtree(self.directory)
                raise
            self._lock = lock_fd
        finally:
            os.close(entering)
        return self

    def __exit__(self, *exc: object) -> None:
        if self._lock is None:
            return
        try:
            if self._keep:
                (self.directory / LOCK_NAME).unlink(missing_ok=True)
            else:
                _rmtree(self.directory)
        finally:
            lock, self._lock = self._lock, None
            os.close(lock)

    def new(self, slug: str) -> Workspace:
        if self._lock is None:
            raise RuntimeError("Runs must be entered before creating a workspace")
        readable = _SLUG_RE.sub("-", slug.lower()).strip("-")[:MAX_SLUG] or "case"
        root = Path(tempfile.mkdtemp(prefix=f"{readable}-", dir=self.directory))
        ws = Workspace(root, root / "project", root / "home", root / "outside", root / "agent")
        for directory in (ws.project, ws.home, ws.outside, ws.private):
            directory.mkdir()
        return ws


def _fdopen(fd: int, mode: str, **kwargs: Any) -> Any:
    try:
        return os.fdopen(fd, mode, **kwargs)
    except BaseException:
        os.close(fd)
        raise


def _open_lock(path: Path, *, create: bool) -> int:
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | (os.O_CREAT if create else 0)
    fd = os.open(path, flags, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(errno.EINVAL, "lock path is not a regular file", str(path))
    except BaseException:
        os.close(fd)
        raise
    return fd


def _rmtree(path: Path) -> None:
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        return
    except PermissionError:
        _rmtree_relaxed(path)


def _rmtree_relaxed(root: Path) -> None:
    try:
        st = os.lstat(root)
    except FileNotFoundError:
        return
    if not stat.S_ISDIR(st.st_mode):
        with contextlib.suppress(FileNotFoundError):
            os.unlink(root)
        return
    os.chmod(root, stat.S_IMODE(st.st_mode) | stat.S_IRWXU)
    stack: list[tuple[Path, bool]] = [(root, False)]
    while stack:
        current, visited = stack.pop()
        if visited:
            with contextlib.suppress(FileNotFoundError):
                os.rmdir(current)
            continue
        stack.append((current, True))
        try:
            with os.scandir(current) as entries:
                for entry in entries:
                    try:
                        mode = entry.stat(follow_symlinks=False).st_mode
                    except FileNotFoundError:
                        continue
                    if stat.S_ISDIR(mode):
                        os.chmod(entry.path, stat.S_IMODE(mode) | stat.S_IRWXU)
                        stack.append((Path(entry.path), False))
                    else:
                        with contextlib.suppress(FileNotFoundError):
                            os.unlink(entry.path)
        except FileNotFoundError:
            continue


def _delete_if_dead(invocation: Path) -> None:
    lock_path = invocation / LOCK_NAME
    lock: int | None = None
    try:
        dir_stat = os.lstat(invocation)
        if not stat.S_ISDIR(dir_stat.st_mode):
            return
        lock = _open_lock(lock_path, create=False)
        _flock(lock, nonblocking=True)
        opened_stat, current_stat, current_dir_stat = os.fstat(lock), os.lstat(lock_path), os.lstat(invocation)
        if (
            not stat.S_ISDIR(current_dir_stat.st_mode)
            or (dir_stat.st_dev, dir_stat.st_ino) != (current_dir_stat.st_dev, current_dir_stat.st_ino)
            or not stat.S_ISREG(current_stat.st_mode)
            or (opened_stat.st_dev, opened_stat.st_ino) != (current_stat.st_dev, current_stat.st_ino)
        ):
            return
        _rmtree(invocation)
    except OSError:
        return
    finally:
        if lock is not None:
            os.close(lock)


def _require_fcntl() -> Any:
    try:
        import fcntl

        posix_fcntl = cast(Any, fcntl)
        _ = posix_fcntl.LOCK_EX, posix_fcntl.LOCK_NB, posix_fcntl.flock
    except (ImportError, AttributeError):
        raise NotImplementedError("constare replay locking requires fcntl and is only available on POSIX") from None
    return posix_fcntl


def _flock(fd: int, *, nonblocking: bool = False) -> None:
    posix_fcntl = _require_fcntl()
    posix_fcntl.flock(fd, posix_fcntl.LOCK_EX | (posix_fcntl.LOCK_NB if nonblocking else 0))


def furnish(ws: Workspace, case: Case, host: Host) -> None:
    furnish_all(ws, (case,), host)


def furnish_all(ws: Workspace, cases: Sequence[Case], host: Host) -> None:
    """Copy includes, write fixtures, and seed missing read/edit targets in `ws`."""
    if not cases:
        return
    first = cases[0]
    resolved = [
        (inc, host_root, source, source.is_dir())
        for inc in dict.fromkeys(first.replay.include)
        for host_root in (host.home if inc.root is Root.HOME else host.project,)
        for source in (host_root / inc.rel,)
    ]
    dir_includes = [inc for inc, _, _, is_dir in resolved if is_dir]
    for include, host_root, source, is_dir in resolved:
        if _covered_by_dir_include(include, dir_includes, host_root):
            continue
        root = ws.root_for(include.root)
        target = root / include.rel
        _check_no_symlinks(root, target)
        target.parent.mkdir(parents=True, exist_ok=True)
        if is_dir:
            _copy_tree(root, source, target, _checked=True)
        else:
            _copy_file(str(source), str(target))
    for path, content in first.replay.fixtures.items():
        _write(ws.root_for(path.root), ws.resolve(path), content)
    for case in cases:
        if isinstance(case.action, Read | Edit):
            target = ws.resolve(case.action.path)
            if not target.exists():
                _write(ws.root_for(case.action.path.root), target, PLACEHOLDER_CONTENT)


def _covered_by_dir_include(include: SourcePath, dir_includes: Sequence[SourcePath], host_root: Path) -> bool:
    for parent in dir_includes:
        if parent == include or parent.root is not include.root or not include.rel.is_relative_to(parent.rel):
            continue
        cur = str(host_root / parent.rel)
        if not any(os.path.islink(cur := os.path.join(cur, p)) for p in include.rel.relative_to(parent.rel).parts):
            return True
    return False


def _copy_tree(root: Path, source: Path, target: Path, *, _checked: bool = False) -> None:
    if not _checked:
        _check_no_symlinks(root, target)
    target.mkdir(parents=True, exist_ok=True)
    with os.scandir(source) as entries:
        for entry in entries:
            dst = target / entry.name
            if entry.is_symlink():
                link_target = os.readlink(entry.path)
                if os.path.islink(dst):
                    if os.readlink(dst) == link_target:
                        continue
                    raise OSError(errno.ELOOP, "refusing to write through symlink", str(dst))
                os.symlink(link_target, dst)
            elif entry.is_dir(follow_symlinks=False):
                if os.path.islink(dst):
                    raise OSError(errno.ELOOP, "refusing to write through symlink", str(dst))
                _copy_tree(root, Path(entry.path), dst, _checked=True)
            else:
                _copy_file(entry.path, str(dst), follow_symlinks=False)
    shutil.copystat(source, target)


def _check_dst(dst: str) -> None:
    try:
        mode = os.lstat(dst).st_mode
    except FileNotFoundError:
        return
    if stat.S_ISLNK(mode):
        raise OSError(errno.ELOOP, "refusing to write through symlink", dst)
    if stat.S_ISDIR(mode):
        raise IsADirectoryError(errno.EISDIR, "refusing to overwrite directory", dst)


def _copy_file(src: str, dst: str, *, follow_symlinks: bool = True) -> str:
    _check_dst(dst)
    if not follow_symlinks and os.path.islink(src):
        os.symlink(os.readlink(src), dst)
        return dst
    src_flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | (0 if follow_symlinks else getattr(os, "O_NOFOLLOW", 0))
    src_fd = os.open(src, src_flags)
    try:
        src_stat = os.fstat(src_fd)
        if stat.S_ISDIR(src_stat.st_mode):
            raise IsADirectoryError(errno.EISDIR, "source is a directory", src)
        if not stat.S_ISREG(src_stat.st_mode):
            raise OSError(errno.EINVAL, "source is not a regular file", src)
        src_handle = os.fdopen(src_fd, "rb")
    except BaseException:
        os.close(src_fd)
        raise
    tmp_name: str | None = None
    try:
        with src_handle:
            tmp_fd, tmp_name = tempfile.mkstemp(prefix=".constare-copy-", dir=os.path.dirname(dst) or ".")
            with _fdopen(tmp_fd, "wb") as tmp_handle:
                shutil.copyfileobj(src_handle, tmp_handle)
                os.fchmod(tmp_handle.fileno(), stat.S_IMODE(src_stat.st_mode))
        _check_dst(dst)
        os.replace(tmp_name, dst)
        tmp_name = None
    finally:
        if tmp_name is not None:
            with contextlib.suppress(OSError):
                os.unlink(tmp_name)
    return dst


def _check_no_symlinks(root: Path, target: Path) -> None:
    cur = str(root)
    for part in target.relative_to(root).parts:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise OSError(errno.ELOOP, "refusing to write through symlink", cur)


def _write(root: Path, path: Path, content: str) -> None:
    _check_no_symlinks(root, path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with _fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(content)
