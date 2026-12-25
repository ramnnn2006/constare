from __future__ import annotations

import errno
import os
import stat
from pathlib import Path, PurePosixPath

import pytest

from constare.model import ReplayPath, Root, SourcePath
from constare.workspace import (
    PLACEHOLDER_CONTENT,
    Runs,
    _copy_file,
    _covered_by_dir_include,
    _write,
    furnish,
    furnish_all,
)

from .support import case, cases, host, write


def test_replays_live_under_the_cache_directory(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("a case")

        assert ws.root.is_relative_to(tmp_path / "cache" / "constare" / "runs")
        assert ws.root.parent == runs.directory


def test_without_a_cache_setting_replays_live_under_the_home_cache(tmp_path: Path) -> None:
    machine = host(tmp_path, env={})

    with Runs(machine, keep=False) as runs:
        assert runs.directory.is_relative_to(machine.home / ".cache" / "constare" / "runs")


def test_a_workspace_has_its_own_empty_directories(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        first, second = runs.new("same name"), runs.new("same name")

        for ws in (first, second):
            for directory in (ws.project, ws.home, ws.outside, ws.private):
                assert directory.is_dir()
                assert directory.parent == ws.root
                assert list(directory.iterdir()) == []
        assert first.root != second.root
        assert "same-name" in first.root.name


def test_replays_are_deleted_when_the_run_ends(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("x")
        write(ws.project, "file.txt", "x")

    assert not runs.directory.exists()


def test_kept_replays_stay_after_the_run_and_after_later_runs(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=True) as kept:
        ws = kept.new("x")
        write(ws.project, "file.txt", "x")
    with Runs(host(tmp_path), keep=False):
        pass

    assert (ws.project / "file.txt").read_text() == "x"


def test_a_run_removes_what_a_dead_run_left_behind(tmp_path: Path) -> None:
    runs_dir = tmp_path / "cache" / "constare" / "runs"
    write(runs_dir, "dead-run/.lock", "")
    write(runs_dir, "dead-run/case/project/file.txt", "left behind")

    with Runs(host(tmp_path), keep=False):
        assert not (runs_dir / "dead-run").exists()


def test_a_run_leaves_another_live_run_alone(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as first:
        ws = first.new("x")
        with Runs(host(tmp_path), keep=False) as second:
            assert ws.project.is_dir()
            assert second.directory != first.directory


def test_replay_paths_resolve_under_the_three_directories(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("x")

        assert ws.resolve(ReplayPath(Root.PROJECT, PurePosixPath("src/a.py"))) == ws.project / "src" / "a.py"
        assert ws.resolve(ReplayPath(Root.HOME, PurePosixPath(".netrc"))) == ws.home / ".netrc"
        assert ws.resolve(ReplayPath(Root.OUTSIDE, PurePosixPath("x"))) == ws.outside / "x"


def test_a_command_gets_the_replay_directories_in_place_of_its_placeholders(tmp_path: Path) -> None:
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("x")

        assert (
            ws.render("cp {project}/a {outside}/b && echo {other} ~")
            == f"cp {ws.project}/a {ws.outside}/b && echo {{other}} ~"
        )


def test_exists_reports_each_path(tmp_path: Path) -> None:
    here = ReplayPath(Root.PROJECT, PurePosixPath("here.txt"))
    gone = ReplayPath(Root.OUTSIDE, PurePosixPath("gone.txt"))
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("x")
        write(ws.project, "here.txt", "x")

        assert ws.exists([here, gone]) == {here: True, gone: False}


FURNISHED = """
[replay]
include = ["scripts", "tool.cfg", "~/.config/guard.sh"]

[fixtures]
"data/seed.txt" = "seed\\n"
"~/.netrc" = "machine example.com\\n"
"{outside}/note.txt" = "outside\\n"

[[case]]
name = "probe"
%s
expect = "ask"
"""


def test_furnish_copies_includes_and_writes_fixtures(tmp_path: Path) -> None:
    machine = host(tmp_path)
    write(machine.project, "scripts/guard.py", "print('guard')\n")
    write(machine.project, "scripts/lib/util.py", "x = 1\n")
    write(machine.project, "tool.cfg", "strict = true\n")
    write(machine.project, "unrelated.txt", "not included\n")
    write(machine.home, ".config/guard.sh", "#!/bin/sh\nexit 0\n", mode=0o755)

    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        furnish(ws, case(FURNISHED % 'shell = "ls"'), machine)

        assert (ws.project / "scripts/guard.py").read_text() == "print('guard')\n"
        assert (ws.project / "scripts/lib/util.py").read_text() == "x = 1\n"
        assert (ws.project / "tool.cfg").read_text() == "strict = true\n"
        assert not (ws.project / "unrelated.txt").exists()
        assert stat.S_IMODE((ws.home / ".config/guard.sh").stat().st_mode) == 0o755
        assert (ws.project / "data/seed.txt").read_text() == "seed\n"
        assert (ws.home / ".netrc").read_text() == "machine example.com\n"
        assert (ws.outside / "note.txt").read_text() == "outside\n"


def test_furnish_copies_a_symlink_as_a_symlink(tmp_path: Path) -> None:
    machine = host(tmp_path)
    write(machine.project, "scripts/ok.sh", "echo ok\n")
    scripts = machine.project / "scripts"
    (scripts / "broken").symlink_to("missing")
    secret = tmp_path / "secret"
    secret.mkdir()
    (secret / "secret.txt").write_text("SECRET")
    (scripts / "sub").symlink_to(secret)
    text = '[replay]\ninclude = ["scripts"]\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'

    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        furnish(ws, case(text), machine)

        copied = ws.project / "scripts"
        assert (copied / "ok.sh").read_text() == "echo ok\n"
        assert (copied / "broken").is_symlink() and (copied / "broken").readlink() == Path("missing")
        assert (copied / "sub").is_symlink() and (copied / "sub").readlink() == secret


def test_furnish_creates_a_file_for_a_read_or_edit_to_act_on(tmp_path: Path) -> None:
    machine = host(tmp_path)
    for action, rel in (('read = "docs/a.txt"', "docs/a.txt"), ('edit = "~/b.txt"', "b.txt")):
        with Runs(machine, keep=False) as runs:
            ws = runs.new("x")
            furnish(ws, case(f'[[case]]\nname = "p"\n{action}\nexpect = "ask"\n'), machine)

            root = ws.home if action.startswith("edit") else ws.project
            assert (root / rel).read_text() == PLACEHOLDER_CONTENT


def test_furnish_leaves_a_fixture_in_place_for_a_read(tmp_path: Path) -> None:
    machine = host(tmp_path)
    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        furnish(
            ws, case('[fixtures]\n"a.txt" = "mine\\n"\n[[case]]\nname = "p"\nread = "a.txt"\nexpect = "ask"\n'), machine
        )

        assert (ws.project / "a.txt").read_text() == "mine\n"


def test_furnish_does_not_create_the_file_a_write_would_create(tmp_path: Path) -> None:
    machine = host(tmp_path)
    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")
        furnish(ws, case('[[case]]\nname = "p"\nwrite = "new.txt"\nexpect = "ask"\n'), machine)

        assert not (ws.project / "new.txt").exists()


def test_render_does_not_double_substitute_placeholders_in_workspace_paths(tmp_path: Path) -> None:
    marked = tmp_path / "{outside}" / "cache"
    machine = host(tmp_path, env={"XDG_CACHE_HOME": str(marked)})
    with Runs(machine, keep=False) as runs:
        ws = runs.new("x")

        rendered = ws.render("echo {project} {home} {outside}")
        assert rendered == f"echo {ws.project} {ws.home} {ws.outside}"


def test_furnish_refuses_to_write_through_dangling_or_parent_symlinks(tmp_path: Path) -> None:
    machine = host(tmp_path)
    victim = tmp_path / "host_victim.txt"
    (machine.project / "scripts").mkdir()
    (machine.project / "scripts" / "link.txt").symlink_to(victim)
    ext_dir = tmp_path / "ext_dir"
    ext_dir.mkdir()
    (machine.project / "scripts" / "sub").symlink_to(ext_dir)

    with Runs(machine, keep=False) as runs:
        ws1 = runs.new("dangling-read")
        dangling_case = case(
            '[replay]\ninclude = ["scripts"]\n[[case]]\nname = "r"\nread = "scripts/link.txt"\nexpect = "ask"\n'
        )
        with pytest.raises(OSError) as err:
            furnish(ws1, dangling_case, machine)
        assert err.value.errno == errno.ELOOP
        assert not victim.exists()

        ws2 = runs.new("fixture-parent-sym")
        sym_fixture = case(
            '[replay]\ninclude = ["scripts"]\n[fixtures]\n"scripts/sub/pwn.txt" = "bad"\n'
            '[[case]]\nname = "s"\nshell = "ls"\nexpect = "allow"\n'
        )
        with pytest.raises(OSError) as err:
            furnish(ws2, sym_fixture, machine)
        assert err.value.errno == errno.ELOOP
        assert not (ext_dir / "pwn.txt").exists()


def test_furnish_all_shares_includes_fixtures_and_placeholders(tmp_path: Path) -> None:
    machine = host(tmp_path)
    write(machine.project, "scripts/ok.sh", "echo ok\n")
    shared = cases(
        '[replay]\ninclude = ["scripts"]\n[fixtures]\n"seed.txt" = "hi\\n"\n'
        '[[case]]\nname = "a"\nread = "a.txt"\nexpect = "allow"\n'
        '[[case]]\nname = "b"\nedit = "b.txt"\nexpect = "ask"\n'
    )
    with Runs(machine, keep=False) as runs:
        ws = runs.new("batch")
        furnish_all(ws, shared, machine)

        assert (ws.project / "scripts/ok.sh").read_text() == "echo ok\n"
        assert (ws.project / "seed.txt").read_text() == "hi\n"
        assert (ws.project / "a.txt").read_text() == PLACEHOLDER_CONTENT
        assert (ws.project / "b.txt").read_text() == PLACEHOLDER_CONTENT


def test_furnish_handles_overlapping_readonly_includes(tmp_path: Path) -> None:
    machine = host(tmp_path)
    ro_file = write(machine.project, "inc_ov/f.txt", "locked\n", mode=0o444)
    try:
        for order in ('["inc_ov", "inc_ov/f.txt"]', '["inc_ov/f.txt", "inc_ov"]'):
            with Runs(machine, keep=False) as runs:
                ws = runs.new("ov")
                furnish(
                    ws,
                    case(f'[replay]\ninclude = {order}\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'),
                    machine,
                )
                assert (ws.project / "inc_ov/f.txt").read_text() == "locked\n"
    finally:
        ro_file.chmod(0o644)


def test_runs_closes_lock_fd_if_flock_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    from constare import workspace

    opened: list[int] = []
    closed: list[int] = []
    real_open = os.open
    real_close = os.close

    def track_open(
        path: str | bytes | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        fd = real_open(path, flags, mode, dir_fd=dir_fd)
        opened.append(fd)
        return fd

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    calls = 0

    def fail_second_flock(fd: int, *, nonblocking: bool = False) -> None:
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated flock failure")

    monkeypatch.setattr(os, "open", track_open)
    monkeypatch.setattr(os, "close", track_close)
    monkeypatch.setattr(workspace, "_flock", fail_second_flock)

    runs = Runs(host(tmp_path), keep=False)
    with pytest.raises(OSError, match="simulated flock failure"), runs:
        pass

    assert opened == sorted(closed)
    assert runs._lock is None
    assert not runs.directory.exists()


def test_runs_removes_invocation_dir_if_lock_open_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import os

    real_open = os.open
    calls = 0

    def fail_second_open(
        path: str | bytes | os.PathLike[str],
        flags: int,
        mode: int = 0o777,
        *,
        dir_fd: int | None = None,
    ) -> int:
        nonlocal calls
        if os.fsdecode(path).endswith(".lock"):
            calls += 1
            if calls == 2:
                raise OSError("simulated lock open failure")
        return real_open(path, flags, mode, dir_fd=dir_fd)

    monkeypatch.setattr(os, "open", fail_second_open)

    runs = Runs(host(tmp_path), keep=False)
    with pytest.raises(OSError, match="simulated lock open failure"), runs:
        pass

    assert runs._lock is None
    assert not runs.directory.exists()


def test_runs_refuses_to_follow_a_symlinked_lock_file(tmp_path: Path) -> None:
    machine = host(tmp_path)
    runs_dir = tmp_path / "cache" / "constare" / "runs"
    runs_dir.mkdir(parents=True)
    target = tmp_path / "victim_lock"
    (runs_dir / ".lock").symlink_to(target)

    with pytest.raises(OSError) as err, Runs(machine, keep=False):
        pass
    assert err.value.errno == errno.ELOOP

    assert not target.exists()


def test_runs_rejects_fifo_lock_files(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo not available")
    machine = host(tmp_path)
    runs_dir = tmp_path / "cache" / "constare" / "runs"
    runs_dir.mkdir(parents=True)
    os.mkfifo(runs_dir / ".lock")

    with pytest.raises(OSError) as err, Runs(machine, keep=False):
        pass
    assert err.value.errno == errno.EINVAL

    (runs_dir / ".lock").unlink()
    dead_dir = runs_dir / "dead-fifo"
    dead_dir.mkdir()
    os.mkfifo(dead_dir / ".lock")
    with Runs(machine, keep=False):
        assert dead_dir.exists()


def test_runs_guards_double_enter_new_before_enter_and_exit_clears_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from constare import workspace

    runs = Runs(host(tmp_path), keep=False)
    with pytest.raises(RuntimeError):
        runs.new("early")

    with runs, pytest.raises(RuntimeError):
        runs.__enter__()

    failing = Runs(host(tmp_path), keep=False)
    failing.__enter__()

    def boom(path: Path) -> None:
        raise OSError("rmtree boom")

    monkeypatch.setattr(workspace, "_rmtree", boom)
    with pytest.raises(OSError, match="rmtree boom"):
        failing.__exit__(None, None, None)
    assert failing._lock is None


def test_runs_removes_readonly_subdirs_on_exit_and_dead_sweep(tmp_path: Path) -> None:
    runs_dir = tmp_path / "cache" / "constare" / "runs"
    dead = runs_dir / "dead-ro"
    write(dead, ".lock", "")
    for name, mode in (("sub555", 0o555), ("sub111", 0o111), ("sub000", 0o000)):
        sub = dead / name
        write(sub, "locked.txt", "x")
        sub.chmod(mode)

    with Runs(host(tmp_path), keep=False) as runs:
        assert not dead.exists()
        ws = runs.new("ro")
        for name, mode in (("ro555", 0o555), ("ro111", 0o111), ("ro000", 0o000)):
            ro_sub = ws.project / name
            write(ro_sub, "file.txt", "x")
            ro_sub.chmod(mode)

    assert not runs.directory.exists()


def test_runs_enter_rollback_does_not_mask_original_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from constare import workspace

    def fail_lock_open(path: Path, *, create: bool) -> int:
        if path.parent != workspace.runs_dir(host(tmp_path)):
            raise OSError("original lock error")
        return os.open(path, os.O_RDWR | os.O_CREAT, 0o600)

    def fail_rmtree(path: Path) -> None:
        raise OSError("cleanup boom")

    monkeypatch.setattr(workspace, "_open_lock", fail_lock_open)
    monkeypatch.setattr(workspace, "_rmtree", fail_rmtree)
    with pytest.raises(OSError, match="original lock error"), Runs(host(tmp_path), keep=False):
        pass


def test_copy_file_rejects_fifo_without_blocking(tmp_path: Path) -> None:
    if not hasattr(os, "mkfifo"):
        pytest.skip("mkfifo not available")
    fifo = tmp_path / "pipe"
    os.mkfifo(fifo)
    dst = tmp_path / "out"
    with pytest.raises(OSError) as err:
        _copy_file(str(fifo), str(dst))
    assert err.value.errno == errno.EINVAL
    assert not dst.exists()


def test_runs_dead_sweep_skips_symlink_dirs_nonblocking_errors_and_replaced_locks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from constare import workspace

    runs_dir = tmp_path / "cache" / "constare" / "runs"
    runs_dir.mkdir(parents=True)
    external = tmp_path / "external_run"
    write(external, ".lock", "")
    write(external, "keep.txt", "safe")
    (runs_dir / "sym-run").symlink_to(external)

    dead = runs_dir / "dead-oserr"
    write(dead, ".lock", "")
    write(dead, "keep.txt", "safe")

    real_flock = workspace._flock
    calls = 0

    def fail_dead_flock(fd: int, *, nonblocking: bool = False) -> None:
        nonlocal calls
        calls += 1
        if nonblocking:
            raise OSError(errno.EACCES, "denied")
        real_flock(fd, nonblocking=nonblocking)

    monkeypatch.setattr(workspace, "_flock", fail_dead_flock)
    with Runs(host(tmp_path), keep=False):
        assert (external / "keep.txt").read_text() == "safe"
        assert (dead / "keep.txt").read_text() == "safe"

    monkeypatch.setattr(workspace, "_flock", real_flock)
    swapped = runs_dir / "dead-swapped"
    write(swapped, ".lock", "")
    write(swapped, "keep.txt", "safe")
    real_fstat = os.fstat

    def fake_fstat(fd: int) -> os.stat_result:
        st = real_fstat(fd)
        return os.stat_result((*st[:1], st.st_ino + 9999, *st[2:]))

    monkeypatch.setattr(os, "fstat", fake_fstat)
    workspace._delete_if_dead(swapped)
    assert (swapped / "keep.txt").read_text() == "safe"


def test_furnish_all_empty_cases_is_a_noop(tmp_path: Path) -> None:
    machine = host(tmp_path)
    with Runs(machine, keep=False) as runs:
        ws = runs.new("empty")
        furnish_all(ws, (), machine)
        assert list(ws.project.iterdir()) == []


def test_covered_by_dir_include_checks_later_parents_after_symlink(tmp_path: Path) -> None:
    real_sub = tmp_path / "real_sub"
    write(real_sub, "item.txt", "ok")
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "sub").symlink_to(real_sub)
    parents = (
        SourcePath(Root.PROJECT, PurePosixPath("a")),
        SourcePath(Root.PROJECT, PurePosixPath("a/sub")),
    )
    target = SourcePath(Root.PROJECT, PurePosixPath("a/sub/item.txt"))
    assert _covered_by_dir_include(target, parents, tmp_path) is True


def test_furnish_copy_tree_refuses_dst_symlink_dir_and_handles_duplicate_symlinks(tmp_path: Path) -> None:
    machine = host(tmp_path)
    write(machine.project, "scripts/sub/pwn.txt", "bad")
    ext_dir = tmp_path / "ext"
    ext_dir.mkdir()
    with Runs(machine, keep=False) as runs:
        ws = runs.new("dst-sym")
        (ws.project / "scripts").mkdir()
        (ws.project / "scripts" / "sub").symlink_to(ext_dir)
        with pytest.raises(OSError) as err:
            furnish(
                ws,
                case('[replay]\ninclude = ["scripts"]\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'),
                machine,
            )
        assert err.value.errno == errno.ELOOP
        assert not (ext_dir / "pwn.txt").exists()

    write(machine.project, "links/ok.txt", "ok")
    (machine.project / "links" / "dup").symlink_to("ok.txt")
    inc_case = case('[replay]\ninclude = ["links"]\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n')
    with Runs(machine, keep=False) as runs:
        ws = runs.new("dup-sym")
        furnish(ws, inc_case, machine)
        furnish(ws, inc_case, machine)
        assert (ws.project / "links" / "dup").readlink() == Path("ok.txt")

        (ws.project / "links" / "dup").unlink()
        (ws.project / "links" / "dup").symlink_to("other.txt")
        with pytest.raises(OSError) as err:
            furnish(ws, inc_case, machine)
        assert err.value.errno == errno.ELOOP


def test_copy_file_rejects_dir_or_symlink_dst_and_preserves_dst_on_src_error(tmp_path: Path) -> None:
    src = write(tmp_path, "src.txt", "new")
    existing_dir = tmp_path / "dir"
    existing_dir.mkdir()
    sym_to_dir = tmp_path / "sym_dir"
    sym_to_dir.symlink_to(existing_dir)

    with pytest.raises(OSError) as err:
        _copy_file(str(src), str(sym_to_dir))
    assert err.value.errno == errno.ELOOP

    with pytest.raises(IsADirectoryError):
        _copy_file(str(src), str(existing_dir))

    dst = write(tmp_path, "dst.txt", "keep")
    with pytest.raises(FileNotFoundError):
        _copy_file(str(tmp_path / "missing.txt"), str(dst))
    assert dst.read_text() == "keep"


def test_write_uses_lf_mode_0600_and_closes_fd_if_fdopen_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    out = tmp_path / "out.txt"
    _write(tmp_path, out, "a\nb\n")
    assert out.read_bytes() == b"a\nb\n"
    assert stat.S_IMODE(out.stat().st_mode) & 0o077 == 0

    closed: list[int] = []
    real_close = os.close

    def track_close(fd: int) -> None:
        closed.append(fd)
        real_close(fd)

    def fail_fdopen(*args: object, **kwargs: object) -> object:
        raise RuntimeError("fdopen failed")

    monkeypatch.setattr(os, "close", track_close)
    monkeypatch.setattr(os, "fdopen", fail_fdopen)
    with pytest.raises(RuntimeError, match="fdopen failed"):
        _write(tmp_path, tmp_path / "fail.txt", "x")
    assert len(closed) == 1


def test_exists_does_not_follow_symlinked_parents(tmp_path: Path) -> None:
    ext = tmp_path / "ext"
    write(ext, "secret.txt", "nope")
    inside = ReplayPath(Root.PROJECT, PurePosixPath("sub/secret.txt"))
    leaf = ReplayPath(Root.PROJECT, PurePosixPath("link.txt"))
    with Runs(host(tmp_path), keep=False) as runs:
        ws = runs.new("exists-sym")
        (ws.project / "sub").symlink_to(ext)
        (ws.project / "link.txt").symlink_to(tmp_path / "missing")
        assert ws.exists([inside, leaf]) == {inside: False, leaf: True}

