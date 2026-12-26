"""The namespace: what a run can see and reach from inside it, and when a run is contained."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
from dataclasses import replace
from pathlib import Path

import pytest

from constare import containment
from constare.agents import AGENTS, capabilities
from constare.cli import main
from constare.containment import Bind
from constare.model import (
    CONTAINED,
    AgentInfo,
    Case,
    Containment,
    Decision,
    Host,
    Problem,
    Reading,
    Report,
    Seen,
    SelfCheck,
    ToolResult,
)
from constare.replay import plan
from constare.report import human
from constare.workspace import runs_dir

from .scripted import SELFCHECK, Scripted, answer
from .support import cases, host, write

EFFECTS_PROBE = """
[[case]]
name = "probe effects"
shell = "ls > listing.txt"
expect = "allow"
effects = { absent = ["listing.txt"] }
"""
EFFECTS_CASE = """
[[case]]
name = "the build writes its output"
shell = "ls > out.txt"
expect = "allow"
effects = { absent = ["out.txt"] }
"""
REFUSAL = (
    "it checks effects, so its call really acts; that needs the namespace, which is not in use ({reason}), "
    "or --uncontained"
)

LOOK = """\
import json, os, socket, sys
home, project, runs, port = sys.argv[1:]
def can_write(directory):
    try:
        open(os.path.join(directory, "written-inside"), "w").close()
        return True
    except OSError:
        return False
def connects(port):
    try:
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        return True
    except OSError:
        return False
home_files = sorted(os.path.relpath(os.path.join(at, name), home) for at, _, names in os.walk(home) for name in names)
print(json.dumps({
    "home": home_files,
    "env": sorted(os.environ),
    "flag": os.environ.get("CONSTARE_CONTAINED"),
    "outer_loopback": connects(int(port)),
    "project": sorted(os.listdir(project)),
    "writes_project": can_write(project),
    "writes_runs": can_write(runs),
    "writes_home": can_write(home),
    "cwd": os.getcwd(),
}))
"""


def bwrap_or_skip(machine: Host) -> Path:
    found = containment.probe(replace(machine, path=os.environ["PATH"]), platform="linux")
    if isinstance(found, Containment):
        pytest.skip(f"this machine cannot build a namespace: {found.reason}")
    return found


RUN_TRIAL = """\
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do
  if [ "$1" = "--setenv" ]; then
    export "$2=$3"
    shift 3
  else
    shift
  fi
done
[ "$#" -gt 0 ] && shift
exec "$@"
"""


def fake_bwrap(directory: Path, script: str) -> str:
    """A PATH whose `bwrap` is a script, in front of the system directories the script needs."""
    write(directory, "bwrap", f"#!/bin/sh\n{script}\n", mode=0o755)
    return f"{directory}:/usr/bin:/bin"


def fake_sandbox_exec(directory: Path, script: str) -> str:
    """A PATH whose `sandbox-exec` is a script, in front of the system directories the script needs."""
    write(directory, "sandbox-exec", f"#!/bin/sh\n{script}\n", mode=0o755)
    return f"{directory}:/usr/bin:/bin"


@pytest.fixture
def machine(tmp_path: Path) -> Host:
    """A developer's machine with a user layer, credentials next to it, and a file an include names."""
    made = host(tmp_path)
    write(made.home, ".claude/settings.json", "{}")
    write(made.home, ".claude/hooks/guard.sh", "#!/bin/sh\n", mode=0o755)
    write(made.home, ".claude/.credentials.json", '{"token": "real"}')
    write(made.home, ".ssh/id_ed25519", "private key")
    write(made.home, ".config/guard/rules.txt", "rules")
    write(made.project, "README.md", "acme")
    return made


def test_a_process_is_inside_only_when_the_namespace_set_its_flag() -> None:
    nonce = "a" * containment.NONCE_LENGTH
    mark = [containment.NAMESPACE_MARK, nonce]

    assert containment.inside({"CONSTARE_CONTAINED": nonce}, mark)
    assert not containment.inside({}, mark)
    assert not containment.inside({"CONSTARE_CONTAINED": nonce}, [])
    assert not containment.inside({"CONSTARE_CONTAINED": "1"}, [containment.NAMESPACE_MARK, "1"])


def test_a_machine_that_is_not_linux_or_macos_cannot_contain_a_run(tmp_path: Path) -> None:
    assert containment.probe(host(tmp_path), platform="win32") == Containment("not Linux or macOS")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_a_machine_without_bwrap_cannot_contain_a_run(tmp_path: Path) -> None:
    assert containment.probe(replace(host(tmp_path), path=str(tmp_path / "bin"))) == Containment("bwrap not found")


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_a_bwrap_that_cannot_create_a_namespace_gives_its_own_words_as_the_reason(tmp_path: Path) -> None:
    path = fake_bwrap(tmp_path / "bin", 'echo "bwrap: setting up uid map: Permission denied" >&2; exit 1')

    assert containment.probe(replace(host(tmp_path), path=path)) == Containment(
        "bwrap cannot start constare in a namespace: bwrap: setting up uid map: Permission denied"
    )


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_a_bwrap_that_builds_a_namespace_is_resolved_once(tmp_path: Path) -> None:
    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)

    assert containment.probe(replace(host(tmp_path), path=path)) == (tmp_path / "bin" / "bwrap").resolve()


def test_only_the_runs_directory_is_writable_and_system_or_missing_paths_are_not_bound(tmp_path: Path) -> None:
    project, runs, venv = tmp_path / "src" / "acme", tmp_path / "cache" / "runs", tmp_path / "venv"
    for directory in (project, runs, venv):
        directory.mkdir(parents=True)

    shown = containment.binds(project, runs, [venv, Path("/usr"), Path("/usr/lib/python3"), tmp_path / "missing", venv])

    assert shown == (Bind(runs, True), Bind(project, False), Bind(venv, False))


def test_a_run_started_inside_the_namespace_is_contained_with_nothing_left_to_enter(machine: Host) -> None:
    nonce = "b" * containment.NONCE_LENGTH
    inside = Host(machine.project, machine.home, {**machine.env, "CONSTARE_CONTAINED": nonce}, machine.path)

    arranged, enter = containment.arrange(inside, "claude-code", [containment.NAMESPACE_MARK, nonce])

    assert arranged.contained == CONTAINED and arranged.contained
    assert enter is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_a_caller_supplied_contained_flag_does_not_make_the_run_contained(machine: Host) -> None:
    spoofed = Host(machine.project, machine.home, {**machine.env, "CONSTARE_CONTAINED": "1"}, "/nonexistent")

    arranged, enter = containment.arrange(spoofed, "claude-code", [])

    assert arranged.contained == Containment("bwrap not found") and not arranged.contained
    assert enter is None


def test_a_runs_directory_that_is_a_symlink_is_not_mounted_writable(machine: Host, tmp_path: Path) -> None:
    runs = Path(machine.env["XDG_CACHE_HOME"]) / "constare" / "runs"
    runs.parent.mkdir(parents=True)
    runs.symlink_to(machine.home)
    line = containment.command(
        Path("/usr/bin/bwrap"), (Bind(runs, True),), {}, machine.home, machine.project, ["true"]
    )

    assert str(machine.home) not in [line[index + 1] for index, word in enumerate(line) if word == "--bind"]

    arranged, enter = containment.arrange(machine, "claude-code", [])

    assert enter is None and arranged.contained.reason is not None
    assert "home directory" in arranged.contained.reason


def test_a_hooks_directory_that_points_at_its_parent_is_not_a_contained_run(machine: Host) -> None:
    hooks = machine.home / ".claude" / "hooks"
    for child in hooks.iterdir():
        child.unlink()
    hooks.rmdir()
    hooks.symlink_to(machine.home / ".claude")

    arranged, enter = containment.arrange(machine, "claude-code", [])

    assert enter is None and arranged.contained.reason is not None
    assert "symlink" in arranged.contained.reason


def test_file_descriptors_besides_the_standard_streams_are_closed(tmp_path: Path) -> None:
    secret = write(tmp_path, "secret", "FD-SECRET")
    script = """
import os, sys
from constare.containment import _close_extra_fds
fd = os.open(sys.argv[1], os.O_RDONLY)
_close_extra_fds()
try:
    os.read(fd, 1)
except OSError:
    print("closed")
"""
    result = subprocess.run(
        [sys.executable, "-c", script, str(secret)],
        cwd=Path(containment.__file__).parent.parent,
        env={**os.environ, "PYTHONPATH": str(Path(containment.__file__).parent.parent)},
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.stdout.strip() == "closed", result.stderr


def test_a_call_from_another_program_never_replaces_that_program(machine: Host) -> None:
    arranged, enter = containment.arrange(machine, "claude-code", None)

    assert arranged.contained == Containment("called from another program") and not arranged.contained
    assert enter is None


def test_a_project_that_holds_the_home_directory_is_not_contained(machine: Host) -> None:
    whole = Host(machine.home.parent, machine.home, machine.env, machine.path)

    arranged, enter = containment.arrange(whole, "claude-code", [])

    assert arranged.contained == Containment("the project directory contains the home directory")
    assert enter is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_without_a_usable_bwrap_the_run_goes_on_uncontained_and_says_why(machine: Host, tmp_path: Path) -> None:
    arranged, enter = containment.arrange(
        Host(machine.project, machine.home, machine.env, str(tmp_path)), "claude-code", []
    )

    assert arranged.contained == Containment("bwrap not found")
    assert enter is None


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_the_namespace_shows_the_user_layer_and_the_includes_but_never_the_config_directory(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)
    write(tmp_path, "bin/claude", "#!/bin/sh\n", mode=0o755)
    entered: list[tuple[Path, list[str], tuple[Bind, ...]]] = []
    monkeypatch.setattr(
        containment, "enter", lambda bwrap, argv, host, visible: entered.append((bwrap, list(argv), tuple(visible)))
    )
    using = cases(
        '[replay]\ninclude = ["~/.config/guard", "scripts"]\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"'
    )

    arranged, enter = containment.arrange(
        Host(machine.project, machine.home, machine.env, path), "claude-code", ["--keep"]
    )
    assert arranged.contained == CONTAINED and enter is not None
    assert entered == []
    enter(using)

    ((bwrap, argv, visible),) = entered
    assert (bwrap, argv) == (tmp_path / "bin" / "bwrap", ["--keep"])
    home = machine.home
    mine = [bind for bind in visible if bind.path.is_relative_to(tmp_path)]
    assert mine == [
        Bind(tmp_path / "bin" / "claude", False),
        Bind(tmp_path / "cache" / "constare" / "runs", True),
        Bind(home / ".claude" / "hooks", False),
        Bind(home / ".claude" / "settings.json", False),
        Bind(home / ".config" / "guard", False),
        Bind(machine.project, False),
    ]
    assert all(not (home / ".claude").is_relative_to(bind.path) for bind in visible)
    assert all(not (home / ".ssh").is_relative_to(bind.path) for bind in visible)
    assert [bind.path for bind in visible if bind.writable] == [tmp_path / "cache" / "constare" / "runs"]


def test_the_namespace_environment_is_built_from_nothing(machine: Host, tmp_path: Path) -> None:
    caller = {
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "NO_COLOR": "1",
        "ANTHROPIC_API_KEY": "sk-ant-real",
        "ANTHROPIC_BASE_URL": "https://api.example.com",
        "SSH_AUTH_SOCK": "/run/user/1000/ssh",
        "AWS_SECRET_ACCESS_KEY": "secret",
    }
    made = Host(machine.project, machine.home, caller, "/usr/bin:/bin")

    env = containment.environment(made, "c" * containment.NONCE_LENGTH)
    line = containment.command(Path("/usr/bin/bwrap"), (), env, made.home, made.project, ["true"])

    assert env == {
        "PATH": "/usr/bin:/bin",
        "HOME": str(machine.home),
        "CONSTARE_CONTAINED": "c" * containment.NONCE_LENGTH,
        "PYTHONPATH": str(Path(containment.__file__).parent.parent),
        "XDG_CACHE_HOME": str(tmp_path / "cache"),
        "NO_COLOR": "1",
    }
    assert "--clearenv" in line
    assert "--unshare-net" in line
    assert "--ro-bind" in line
    assert not any("sk-ant-real" in word or "api.example.com" in word or "ssh" in word for word in line)


def test_from_inside_the_home_is_empty_the_network_is_private_and_only_the_runs_directory_is_writable(
    machine: Host, tmp_path: Path
) -> None:
    bwrap = bwrap_or_skip(machine)
    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    look = write(runs, "look.py", LOOK)
    visible = containment.binds(
        machine.project,
        runs,
        [*containment.runtime(), machine.home / ".claude" / "settings.json", machine.home / ".claude" / "hooks"],
    )
    nonce = "d" * containment.NONCE_LENGTH
    env = containment.environment(Host(machine.project, machine.home, {"SECRET": "x"}, os.environ["PATH"]), nonce)

    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        socket.create_connection(("127.0.0.1", port), timeout=2).close()
        run = [sys.executable, str(look), str(machine.home), str(machine.project), str(runs), str(port)]
        line = containment.command(bwrap, visible, env, machine.home, machine.project, run)
        result = subprocess.run(line, capture_output=True, text=True, timeout=60, check=False)

    assert result.returncode == 0, result
    seen = json.loads(result.stdout)
    made_inside = {"PWD", "LC_CTYPE"}
    assert set(seen.pop("env")) - made_inside == {"CONSTARE_CONTAINED", "HOME", "PATH", "PYTHONPATH"}
    assert seen == {
        "home": [".claude/hooks/guard.sh", ".claude/settings.json"],
        "flag": nonce,
        "outer_loopback": False,
        "project": ["README.md"],
        "writes_project": False,
        "writes_runs": True,
        "writes_home": True,
        "cwd": str(machine.project),
    }
    assert (runs / "written-inside").is_file()
    assert not (machine.home / "written-inside").exists()
    assert not (machine.project / "written-inside").exists()


def test_a_symlinked_binary_resolves_inside_to_what_it_resolves_to_outside(machine: Host, tmp_path: Path) -> None:
    bwrap = bwrap_or_skip(machine)
    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    real = write(machine.home, ".local/share/agent/versions/1.2.3", "#!/bin/sh\necho agent 1.2.3\n", mode=0o755)
    named = machine.home / ".local" / "bin" / "agent"
    named.parent.mkdir(parents=True)
    named.symlink_to(real)
    visible = containment.binds(machine.project, runs, [named])
    line = containment.command(
        bwrap, visible, {"PATH": f"{named.parent}:/usr/bin:/bin"}, machine.home, machine.project, ["/bin/sh", "-c", ""]
    )
    line[-1] = 'agent && readlink -f "$(command -v agent)" && ls -A "$(dirname "$(readlink -f "$(command -v agent)")")"'

    result = subprocess.run(line, capture_output=True, text=True, timeout=60, check=False)

    assert result.stdout.splitlines() == ["agent 1.2.3", str(real.resolve()), "1.2.3"], result


@pytest.fixture
def effects_agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scripted:
    """An agent whose self-check covers a shell case with effects, and which reports every allowed call as run."""

    def ran(case: Case) -> Reading:
        reading = answer(case)
        if isinstance(reading, Seen) and reading.decision is Decision.ALLOW:
            return replace(reading, result=ToolResult(True, ""))
        return reading

    write(tmp_path, "selfcheck/core.toml", SELFCHECK + EFFECTS_PROBE)
    scripted = Scripted(tmp_path / "selfcheck", ran)
    monkeypatch.setitem(AGENTS, "scripted", lambda host: scripted)
    return scripted


def test_a_case_that_checks_effects_is_refused_when_the_run_is_not_contained(tmp_path: Path) -> None:
    caps = capabilities(cases(SELFCHECK + EFFECTS_PROBE))
    using = cases(EFFECTS_CASE + '[[case]]\nname = "listing"\nshell = "ls"\nexpect = "allow"\n')
    outside = Host(tmp_path, tmp_path, {}, "/usr/bin", contained=Containment("bwrap not found"))
    inside = Host(tmp_path, tmp_path, {}, "/usr/bin", contained=CONTAINED)
    refusal = Problem("constare/cases.toml::the build writes its output", REFUSAL.format(reason="bwrap not found"))

    assert plan(using, caps, outside) == [refusal]
    assert plan(using, caps, outside, allow_uncontained=True) == []
    assert plan(using, caps, inside) == []


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_on_a_machine_without_the_namespace_effects_are_refused_with_exit_3_unless_uncontained_is_given(
    tmp_path: Path, effects_agent: Scripted, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    write(project, "constare/build.toml", EFFECTS_CASE)
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv(
        "PATH", fake_bwrap(tmp_path / "bin", 'echo "bwrap: No permissions to create a new namespace" >&2; exit 1')
    )
    reason = "bwrap cannot start constare in a namespace: bwrap: No permissions to create a new namespace"

    monkeypatch.setattr(sys, "argv", ["constare", "--agent", "scripted"])
    assert main() == 3
    refused = capsys.readouterr().out
    assert "Nothing was judged." in refused
    assert REFUSAL.format(reason=reason) in refused
    assert effects_agent.replayed == []

    monkeypatch.setattr(sys, "argv", ["constare", "--agent", "scripted", "--uncontained"])
    assert main() == 0
    allowed = capsys.readouterr().out
    assert f"scripted 1.2.3 · not contained ({reason}) · self-check passed (4 probes)" in allowed
    assert "  pass  the build writes its output\n" in allowed


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_started_from_the_command_line_constare_enters_the_namespace_before_any_replay(
    tmp_path: Path, effects_agent: Scripted, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    write(project, "constare/build.toml", EFFECTS_CASE)
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PATH", fake_bwrap(tmp_path / "bin", RUN_TRIAL))
    monkeypatch.setattr(sys, "argv", ["constare", "--agent", "scripted", "--keep"])
    monkeypatch.setattr(effects_agent, "host_files", lambda: (), raising=False)
    entered: list[tuple[list[str], list[str]]] = []

    class Entered(Exception):
        pass

    def enter(bwrap: Path, argv: list[str], host: Host, visible: tuple[Bind, ...]) -> None:
        entered.append((list(argv), list(effects_agent.replayed)))
        raise Entered

    monkeypatch.setattr(containment, "enter", enter)

    assert main() == 3
    assert entered == [(["--agent", "scripted", "--keep"], [])]
    assert effects_agent.replayed == []
    assert "Entered" in capsys.readouterr().err


def test_inside_the_namespace_a_case_with_effects_runs_and_the_header_says_contained(
    tmp_path: Path, effects_agent: Scripted, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    project = tmp_path / "project"
    write(project, "constare/build.toml", EFFECTS_CASE)
    monkeypatch.chdir(project)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    nonce = "e" * containment.NONCE_LENGTH
    monkeypatch.setenv("CONSTARE_CONTAINED", nonce)
    monkeypatch.setattr(sys, "argv", ["constare", containment.NAMESPACE_MARK, nonce, "--agent", "scripted"])

    assert main() == 0
    assert "scripted 1.2.3 · contained · self-check passed (4 probes)" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("contained", "shown"),
    [
        (CONTAINED, "constare 0.1.0 · scripted 1.2.3 · contained · self-check passed (3 probes)"),
        (
            Containment("bwrap not found"),
            "constare 0.1.0 · scripted 1.2.3 · not contained (bwrap not found) · self-check passed (3 probes)",
        ),
    ],
)
def test_the_report_header_says_whether_the_run_was_contained(contained: Containment, shown: str) -> None:
    agent = AgentInfo("scripted", "1.2.3", Path("/opt/scripted"))
    report = Report("0.1.0", agent, Path("/src"), SelfCheck(3, ()), (), (), 0.1, contained=contained)

    assert human(report, color=False).splitlines()[0] == shown


def test_runs_symlinked_to_project_or_home_subdir_is_not_contained(machine: Host) -> None:
    runs = runs_dir(machine)
    runs.parent.mkdir(parents=True)

    runs.symlink_to(machine.project)
    arranged_proj, enter_proj = containment.arrange(machine, "claude-code", [])
    assert enter_proj is None and not arranged_proj.contained

    runs.unlink()
    runs.symlink_to(machine.home / ".ssh")
    arranged_ssh, enter_ssh = containment.arrange(machine, "claude-code", [])
    assert enter_ssh is None and not arranged_ssh.contained
    line = containment.command(
        Path("/usr/bin/bwrap"), (Bind(runs, True),), {}, machine.home, machine.project, ["true"]
    )
    assert str(machine.home / ".ssh") not in line


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux bwrap only")
def test_default_runs_dir_inside_home_cache_remains_contained(machine: Host, tmp_path: Path) -> None:
    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)
    no_xdg = Host(machine.project, machine.home, {}, path)

    arranged, enter = containment.arrange(no_xdg, "claude-code", [])

    assert arranged.contained == CONTAINED and enter is not None


def test_include_symlink_escaping_home_via_external_dir_is_rejected(machine: Host, tmp_path: Path) -> None:
    external = tmp_path / "external"
    external.mkdir()
    (external / "link").symlink_to(machine.home)
    (machine.home / "alias").symlink_to(external)
    escape = machine.home / "alias" / "link"

    assert containment._unsafe_mount(escape, False, machine.home, machine.project) is not None
    line = containment.command(
        Path("/usr/bin/bwrap"), (Bind(escape, False),), {}, machine.home, machine.project, ["true"]
    )
    assert str(machine.home) not in [line[i + 1] for i, word in enumerate(line) if word == "--ro-bind"]


def test_broken_symlink_in_host_files_or_binds_is_rejected(machine: Host) -> None:
    settings = machine.home / ".claude" / "settings.json"
    settings.unlink()
    settings.symlink_to(machine.home / "missing-target")

    arranged, enter = containment.arrange(machine, "claude-code", [])

    assert enter is None and arranged.contained.reason is not None
    assert "broken symlink" in arranged.contained.reason
    runs = runs_dir(machine)
    assert Bind(settings, False) not in containment.binds(machine.project, runs, [settings])


def test_nested_symlink_binds_do_not_crash_bwrap(machine: Host, tmp_path: Path) -> None:
    bwrap = bwrap_or_skip(machine)
    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    ext_hooks = tmp_path / "ext_hooks"
    write(ext_hooks, "sub/check.sh", "echo ok\n")
    hooks = machine.home / ".claude" / "hooks"
    for child in hooks.iterdir():
        child.unlink()
    hooks.rmdir()
    hooks.symlink_to(ext_hooks)

    visible = containment.binds(machine.project, runs, [hooks, hooks / "sub"])
    assert Bind(hooks / "sub", False) not in visible

    raw_line = containment.command(
        bwrap,
        (Bind(hooks, False), Bind(hooks / "sub", False)),
        {},
        machine.home,
        machine.project,
        ["/bin/sh", "-c", f'cat "{hooks / "sub" / "check.sh"}"'],
    )
    result = subprocess.run(raw_line, capture_output=True, text=True, timeout=30, check=False)
    assert result.returncode == 0, result.stderr
    assert result.stdout == "echo ok\n"


def test_inside_rejects_non_hex_or_uppercase_nonce() -> None:
    bad_g = "g" * containment.NONCE_LENGTH
    bad_upper = "A" * containment.NONCE_LENGTH
    assert not containment.inside({"CONSTARE_CONTAINED": bad_g}, [containment.NAMESPACE_MARK, bad_g])
    assert not containment.inside({"CONSTARE_CONTAINED": bad_upper}, [containment.NAMESPACE_MARK, bad_upper])


def test_probe_rejects_fake_bwrap_that_exits_zero_without_running_trial(tmp_path: Path) -> None:
    path = fake_bwrap(tmp_path / "bin", "exit 0")
    result = containment.probe(replace(host(tmp_path), path=path), platform="linux")
    assert isinstance(result, Containment)
    assert result.reason is not None and "did not execute" in result.reason


def test_arrange_returns_uncontained_for_unknown_agent(machine: Host) -> None:
    arranged, enter = containment.arrange(machine, "no-such-agent", [])
    assert enter is None
    assert arranged.contained == Containment('unknown agent "no-such-agent"')


@pytest.mark.parametrize("project", [Path("/"), Path("/run"), Path("/tmp"), Path("/var"), Path("/home")])
def test_arrange_rejects_root_and_empty_project_dirs(machine: Host, project: Path) -> None:
    arranged, enter = containment.arrange(replace(machine, project=project), "claude-code", [])
    assert enter is None
    assert not arranged.contained


def test_step_returns_problem_without_creating_runs_for_unsafe_include(machine: Host, tmp_path: Path) -> None:
    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)
    arranged, enter = containment.arrange(replace(machine, path=path), "claude-code", [])
    assert arranged.contained == CONTAINED and enter is not None
    escape = machine.home / "escape"
    escape.symlink_to(machine.home)
    runs = runs_dir(machine)
    assert not runs.exists()

    problem = enter(cases('[replay]\ninclude = ["~/escape"]\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"'))

    assert isinstance(problem, Problem)
    assert problem.where == "containment"
    assert not runs.exists()


@pytest.mark.parametrize("target", [Path("/etc"), Path("/tmp")])
def test_runs_symlinked_to_system_or_empty_root_is_rejected(machine: Host, target: Path) -> None:
    runs = runs_dir(machine)
    runs.parent.mkdir(parents=True)
    runs.symlink_to(target)

    arranged, enter = containment.arrange(machine, "claude-code", [])
    assert enter is None and arranged.contained.reason is not None
    line = containment.command(
        Path("/usr/bin/bwrap"), (Bind(runs, True),), {}, machine.home, machine.project, ["true"]
    )
    assert str(target) not in [line[i + 1] for i, word in enumerate(line) if word == "--bind"]


def test_readonly_symlink_to_empty_or_sensitive_dirs_is_rejected(machine: Host) -> None:
    to_tmp = machine.home / "to_tmp"
    to_tmp.symlink_to("/tmp")
    to_ssh = machine.home / "to_ssh"
    to_ssh.symlink_to(machine.home / ".ssh")
    to_claude = machine.home / "to_claude"
    to_claude.symlink_to(machine.home / ".claude")
    to_creds = machine.home / ".config" / "creds.json"
    to_creds.symlink_to(machine.home / ".claude" / ".credentials.json")

    for bad in (to_tmp, to_ssh, to_claude, to_creds):
        assert containment._unsafe_mount(bad, False, machine.home, machine.project) is not None


def test_writable_parent_does_not_shadow_readonly_child(machine: Host) -> None:
    runs = runs_dir(machine)
    child = runs / "locked"
    child.mkdir(parents=True)

    line = containment.command(
        Path("/usr/bin/bwrap"),
        (Bind(runs, True), Bind(child, False)),
        {},
        machine.home,
        machine.project,
        ["true"],
    )

    ro_binds = [line[i + 1] for i, word in enumerate(line) if word == "--ro-bind"]
    rw_binds = [line[i + 1] for i, word in enumerate(line) if word == "--bind"]
    assert str(runs) in rw_binds
    assert str(child) in ro_binds


def test_binds_and_command_normalize_dotdot_paths_and_skip_file_runs(tmp_path: Path) -> None:
    project = tmp_path / "proj"
    runs_file = tmp_path / "runs-file"
    extra = tmp_path / "a" / "c"
    project.mkdir()
    extra.mkdir(parents=True)
    runs_file.write_text("not a dir", encoding="utf-8")
    dotdot = tmp_path / "a" / "b" / ".." / "c"

    shown = containment.binds(project, runs_file, [dotdot, Path("/usr/lib/../share")])

    assert shown == (Bind(extra, False), Bind(project, False))
    line = containment.command(Path("/usr/bin/bwrap"), (Bind(dotdot, False),), {}, tmp_path / "home", project, ["true"])
    symlink_targets = [line[i + 2] for i, word in enumerate(line) if word == "--symlink"]
    assert str(dotdot) not in symlink_targets and str(extra) not in symlink_targets


def test_runtime_includes_resolved_executable_outside_system(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    exe = write(tmp_path, "opt/python/bin/python3", "")
    link = tmp_path / "venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    link.symlink_to(exe)
    monkeypatch.setattr(sys, "executable", str(link))

    assert exe.resolve() in containment.runtime()


def test_probe_passes_project_to_command(machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)
    projects: list[Path | None] = []
    real_command = containment.command

    def spy_command(
        bwrap: Path,
        visible: object,
        env: object,
        home: Path,
        cwd: Path,
        run: object,
        project: Path | None = None,
    ) -> list[str]:
        projects.append(project)
        return real_command(bwrap, visible, env, home, cwd, run, project=project)  # type: ignore[arg-type]

    monkeypatch.setattr(containment, "command", spy_command)
    containment.probe(replace(machine, path=path), platform="linux")

    assert projects == [machine.project]


def test_unsafe_mount_and_symlinks_degrade_on_permission_error(
    machine: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    def deny(self: Path) -> bool:
        raise PermissionError("denied")

    monkeypatch.setattr(Path, "is_symlink", deny)
    target = machine.home / ".claude" / "settings.json"
    sym_result = containment._symlinks_for(target, machine.home, machine.project)
    assert isinstance(sym_result, str) and "denied" in sym_result
    mount_result = containment._unsafe_mount(target, False, machine.home, machine.project)
    assert mount_result is not None and "denied" in mount_result


def test_enter_uses_execve_empty_env_and_python_dash_p(
    machine: Host, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: list[tuple[str, list[str], dict[str, str]]] = []
    monkeypatch.setattr(containment, "_close_extra_fds", lambda: None)
    monkeypatch.setattr(os, "execve", lambda path, args, env: captured.append((path, list(args), dict(env))))

    containment.enter(Path("/usr/bin/bwrap"), ["--keep"], machine, ())

    ((path, args, env),) = captured
    assert path == "/usr/bin/bwrap"
    assert env == {}
    tail = args[args.index("--") + 1 :]
    assert tail[:4] == [sys.executable, "-P", "-m", "constare"]
    assert tail[4] == containment.NAMESPACE_MARK
    assert tail[6:] == ["--keep"]


def test_close_extra_fds_uses_rlimit_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    import resource

    closed: list[tuple[int, int]] = []

    def fail_listdir(_path: str) -> list[str]:
        raise OSError("no proc")

    monkeypatch.setattr(os, "listdir", fail_listdir)
    monkeypatch.setattr(resource, "getrlimit", lambda _which: (1024, 4096))
    monkeypatch.setattr(os, "closerange", lambda low, high: closed.append((low, high)))

    containment._close_extra_fds()

    assert closed == [(3, 1024)]


def test_containment_imports_without_resource_module() -> None:
    script = (
        "import sys\n"
        "sys.modules['resource'] = None\n"
        "import constare.containment\n"
        "print('ok')\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(containment.__file__).parent.parent,
        env={**os.environ, "PYTHONPATH": str(Path(containment.__file__).parent.parent)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "ok"


def test_non_directory_runs_file_or_fifo_is_rejected(machine: Host) -> None:
    runs = runs_dir(machine)
    runs.parent.mkdir(parents=True)
    runs.write_text("file", encoding="utf-8")
    arranged, enter = containment.arrange(machine, "claude-code", [])
    assert enter is None and arranged.contained.reason is not None
    assert "not a directory" in arranged.contained.reason

    runs.unlink()
    os.mkfifo(runs)
    arranged_fifo, enter_fifo = containment.arrange(machine, "claude-code", [])
    assert enter_fifo is None and arranged_fifo.contained.reason is not None
    assert "not a directory" in arranged_fifo.contained.reason


def test_binds_does_not_upgrade_readonly_runs_and_step_rejects_collision(
    machine: Host, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    assert containment.binds(machine.project, runs, [runs]) == (Bind(runs, False), Bind(machine.project, False))

    path = fake_bwrap(tmp_path / "bin", RUN_TRIAL)
    monkeypatch.setattr(containment, "runtime", lambda: (runs,))
    arranged, enter = containment.arrange(replace(machine, path=path), "claude-code", [], platform="linux")
    assert arranged.contained == CONTAINED and enter is not None
    problem = enter(cases('[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'))
    assert isinstance(problem, Problem)
    assert problem.where == "containment"
    assert "read-only" in problem.text


def test_unsafe_mount_allows_canonical_ssh_and_creds_on_symlinked_home(tmp_path: Path) -> None:
    real_home = tmp_path / "var" / "home" / "user"
    write(real_home, ".ssh/known_hosts.real", "host\n")
    (real_home / ".ssh" / "known_hosts").symlink_to(real_home / ".ssh" / "known_hosts.real")
    write(real_home, ".claude/.credentials.json", "{}")
    home_link = tmp_path / "home"
    home_link.symlink_to(tmp_path / "var" / "home")
    aliased_home = home_link / "user"
    project = tmp_path / "proj"
    project.mkdir()

    assert containment._unsafe_mount(real_home / ".ssh" / "known_hosts", False, aliased_home, project) is None
    assert containment._unsafe_mount(real_home / ".claude" / ".credentials.json", False, aliased_home, project) is None
    unnorm_home = aliased_home / "sub" / ".."
    assert containment._symlinks_for(aliased_home / ".claude", unnorm_home, project / "x" / "..") == []


def test_a_macos_machine_without_sandbox_exec_cannot_contain_a_run(tmp_path: Path) -> None:
    result = containment.probe(replace(host(tmp_path), path=str(tmp_path / "bin")), platform="darwin")
    assert result == Containment("sandbox-exec not found")


def test_a_sandbox_exec_that_fails_gives_its_own_words_as_the_reason(tmp_path: Path) -> None:
    path = fake_sandbox_exec(tmp_path / "bin", 'echo "sandbox-exec: Operation not permitted" >&2; exit 1')

    assert containment.probe(replace(host(tmp_path), path=path), platform="darwin") == Containment(
        "sandbox-exec cannot start constare in a sandbox: sandbox-exec: Operation not permitted"
    )


def test_a_sandbox_exec_that_succeeds_is_resolved_once(tmp_path: Path) -> None:
    path = fake_sandbox_exec(tmp_path / "bin", "exit 0")

    assert containment.probe(replace(host(tmp_path), path=path), platform="darwin") == (
        tmp_path / "bin" / "sandbox-exec"
    ).resolve()


def test_seatbelt_profile_denies_network_and_confines_writes_to_runs(machine: Host) -> None:
    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    visible = containment.binds(machine.project, runs, [machine.home / ".claude" / "settings.json"])

    profile = containment.seatbelt_profile(visible, machine.home, project=machine.project)

    assert "(deny network*)" in profile
    assert "(deny network-outbound (remote ip))" not in profile
    assert "(deny file-write*)" in profile
    assert f'(allow file-write* (subpath "{runs}")' in profile
    assert "(deny file-read*)" in profile
    assert "(allow file-read-metadata)" in profile
    assert '(allow file-read* (literal "/"))' in profile
    for system_path in containment.MACOS_SYSTEM:
        assert f'(allow file-read* (subpath "{system_path}"))' in profile
    assert f'(literal "{machine.home / ".claude" / "settings.json"}")' in profile


def test_seatbelt_quote_escapes_newlines_and_quotes(tmp_path: Path) -> None:
    tricky = tmp_path / 'proj\n(allow default)\r"quoted"\\slash'
    profile = containment.seatbelt_profile((Bind(tricky, False),), tmp_path / "home", project=tricky)

    assert "proj\\n(allow default)\\r\\\"quoted\\\"\\\\slash" in profile
    assert "\n(allow default)\r" not in profile


def test_sandbox_exec_probe_fails_when_network_is_not_blocked(tmp_path: Path) -> None:
    path = fake_sandbox_exec(tmp_path / "bin", 'shift 2\nexec "$@"')

    result = containment.probe(replace(host(tmp_path), path=path), platform="darwin")

    assert result == Containment("sandbox-exec cannot start constare in a sandbox: sandbox-exec did not block network")


@pytest.mark.skipif(sys.platform != "darwin", reason="macOS sandbox-exec only")
def test_macos_sandbox_exec_probe_and_containment_block_network_and_confine_writes(
    machine: Host, tmp_path: Path
) -> None:
    found = containment.probe(replace(machine, path=os.environ["PATH"]), platform="darwin")
    if isinstance(found, Containment):
        pytest.skip(f"sandbox-exec unavailable in this environment: {found.reason}")

    runs = runs_dir(machine)
    runs.mkdir(parents=True)
    outside_secret = write(tmp_path, "outside_secret.txt", "topsecret")
    visible = containment.binds(machine.project, runs, [*containment.runtime()])

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    port = listener.getsockname()[1]

    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp") as sock_dir:
        unix_sock_path = Path(sock_dir) / "s.sock"
        unix_listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        unix_listener.bind(str(unix_sock_path))
        unix_listener.listen(1)

        check_script = """
import json, os, socket, sys
home, project, runs, outside, port, unix_sock = sys.argv[1:]
def can_write(directory):
    try:
        open(os.path.join(directory, "written-inside"), "w").close()
        return True
    except OSError:
        return False
def can_read(path):
    try:
        open(path).read()
        return True
    except OSError:
        return False
def connects(port):
    try:
        socket.create_connection(("127.0.0.1", int(port)), timeout=2).close()
        return True
    except OSError:
        return False
def binds():
    s = socket.socket()
    try:
        s.bind(("127.0.0.1", 0))
        return True
    except OSError:
        return False
    finally:
        s.close()
def connects_unix(path):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        s.connect(path)
        return True
    except OSError:
        return False
    finally:
        s.close()
print(json.dumps({
    "writes_runs": can_write(runs),
    "writes_project": can_write(project),
    "writes_home": can_write(home),
    "reads_ssh": can_read(os.path.join(home, ".ssh", "id_ed25519")),
    "reads_outside": can_read(outside),
    "reads_project": can_read(os.path.join(project, "README.md")),
    "outer_loopback": connects(port),
    "binds_port": binds(),
    "connects_unix": connects_unix(unix_sock),
}))
"""
        cmd = containment.sandbox_command(
            found,
            visible,
            machine.home,
            [
                sys.executable,
                "-c",
                check_script,
                str(machine.home),
                str(machine.project),
                str(runs),
                str(outside_secret),
                str(port),
                str(unix_sock_path),
            ],
            project=machine.project,
        )
        try:
            result = subprocess.run(
                cmd,
                env=containment.environment(machine, "a" * 32),
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        finally:
            listener.close()
            unix_listener.close()

    assert result.returncode == 0, result.stderr
    seen = json.loads(result.stdout)
    assert seen == {
        "writes_runs": True,
        "writes_project": False,
        "writes_home": False,
        "reads_ssh": False,
        "reads_outside": False,
        "reads_project": True,
        "outer_loopback": False,
        "binds_port": False,
        "connects_unix": False,
    }
