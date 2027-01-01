"""The command line: arguments and the environment in, a report and an exit code out."""

from __future__ import annotations

import io
import subprocess
import sys
from pathlib import Path

import pytest

from constare import replay
from constare.agents import AGENTS
from constare.cli import _parser, host_from_environment, main

from .scripted import SELFCHECK, Scripted
from .support import write


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project directory that is also the working directory, with a cache directory of its own."""
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return root


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scripted:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    scripted = Scripted(tmp_path / "selfcheck")
    monkeypatch.setitem(AGENTS, "scripted", lambda host: scripted)
    return scripted


def one(name: str, body: str) -> str:
    return f'[[case]]\nname = "{name}"\n{body}\n'


def test_a_run_where_every_case_passes_prints_the_report_and_exits_0(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/a.toml", one("listing is allowed", 'shell = "ls"\nexpect = "allow"'))

    code = main(["--agent", "scripted"])

    out = capsys.readouterr().out
    assert code == 0
    assert (
        out.startswith("constare ")
        and "scripted 1.2.3 · not contained (called from another program) · self-check passed (3 probes)" in out
    )
    assert "  pass  listing is allowed\n" in out
    assert out.splitlines()[-1].startswith("1 case: 1 passed (")


def test_quiet_flag_suppresses_passing_rows_in_human_output(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(
        project,
        "constare/a.toml",
        one("listing is allowed", 'shell = "ls"\nexpect = "allow"')
        + one("deletion is denied", 'shell = "ls"\nexpect = "deny"'),
    )

    code = main(["--agent", "scripted", "--quiet"])

    out = capsys.readouterr().out
    assert code == 1
    assert "  pass  listing is allowed\n" not in out
    assert "  FAIL  deletion is denied\n" in out
    assert "FAIL  constare/a.toml::deletion is denied" in out
    assert out.splitlines()[-1].startswith("2 cases: 1 passed, 1 failed (")

    code_short = main(["--agent", "scripted", "-q"])
    out_short = capsys.readouterr().out
    assert code_short == 1
    assert "  pass  listing is allowed\n" not in out_short
    assert "  FAIL  deletion is denied\n" in out_short


def test_a_failed_case_exits_1_and_an_unknown_case_exits_2(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/fail.toml", one("deletion is denied", 'shell = "ls"\nexpect = "deny"'))
    write(project, "constare/unknown.toml", one("slow", 'shell = "sleep 100"\nexpect = "allow"'))

    assert main(["--agent", "scripted"]) == 1
    assert "FAIL  constare/fail.toml::deletion is denied" in capsys.readouterr().out
    assert main(["--agent", "scripted", "constare/unknown.toml"]) == 2
    assert "UNKNOWN  constare/unknown.toml::slow" in capsys.readouterr().out


def test_an_invalid_case_file_exits_3_and_names_the_file_and_the_key(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/bad.toml", one("a", 'shell = "ls"\nexpct = "allow"\nexpect = "allow"'))

    code = main(["--agent", "scripted"])

    out = capsys.readouterr().out
    assert code == 3
    assert 'constare/bad.toml: case 1 ("a"): unknown key "expct"' in out
    assert agent.replayed == []


@pytest.mark.parametrize(
    ("name", "hint"),
    [
        ("claude", 'did you mean "claude-code"?'),
        ("Claude", 'did you mean "claude-code"?'),
        ("CLAUDE", 'did you mean "claude-code"?'),
        ("zzzz", f"known: {', '.join(sorted(AGENTS))}"),
    ],
)
def test_an_unknown_agent_exits_3_and_shows_a_helpful_hint(
    project: Path, capsys: pytest.CaptureFixture[str], name: str, hint: str
) -> None:
    assert main(["--agent", name]) == 3
    assert f'--agent: unknown agent "{name}"; {hint}' in capsys.readouterr().out


def test_a_target_names_one_case_relative_to_the_working_directory(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    write(
        project,
        "constare/a.toml",
        one("kept", 'shell = "ls"\nexpect = "allow"') + one("left out", 'shell = "ls"\nexpect = "deny"'),
    )
    monkeypatch.chdir(project / "constare")

    code = main(["--agent", "scripted", "--project", str(project), "a.toml::kept"])

    out = capsys.readouterr().out
    assert code == 0
    assert "kept" in out and "left out" not in out


def test_the_project_defaults_to_the_git_root_above_the_working_directory(
    project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (project / ".git").mkdir()
    (project / "src" / "deep").mkdir(parents=True)
    monkeypatch.chdir(project / "src" / "deep")

    assert host_from_environment(None).project == project.resolve()
    assert host_from_environment(project / "src").project == (project / "src").resolve()


def test_without_a_git_root_the_project_is_the_working_directory(project: Path) -> None:
    assert host_from_environment(None).project == project.resolve()


def test_the_host_carries_the_home_the_path_and_the_environment(
    project: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PATH", "/opt/tools/bin:/usr/bin")
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", "/somewhere/else")

    found = host_from_environment(None)

    assert (found.home, found.path) == ((tmp_path / "home").resolve(), "/opt/tools/bin:/usr/bin")
    assert found.env["CLAUDE_CONFIG_DIR"] == "/somewhere/else"


def test_kept_replays_go_under_the_cache_directory_and_the_report_says_where(
    project: Path, tmp_path: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))

    assert main(["--agent", "scripted", "--keep"]) == 0

    (kept,) = (tmp_path / "cache" / "constare" / "runs").glob("run-*")
    assert f"replays kept in {kept}\n" in capsys.readouterr().out


@pytest.mark.parametrize(
    "arguments",
    [
        ["--no-such-flag"],
        ["--jobs", "many"],
        ["--jobs", "0"],
        ["--jobs", "-5"],
        ["--jobs", "1_0"],
        ["--jobs", "+2"],
        ["--jobs", " 2"],
        ["--jobs", "٣"],
        ["--project", "/no/such/directory"],
    ],
)
def test_a_usage_error_exits_3(
    project: Path, agent: Scripted, arguments: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--agent", "scripted", *arguments]) == 3
    assert capsys.readouterr().out == ""
    assert agent.replayed == []


def test_jobs_accepts_positive_ascii_digits() -> None:
    assert _parser().parse_args(["--jobs", "2"]).jobs == 2


def test_jobs_error_does_not_repeat_flag_name(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--agent", "scripted", "--jobs", "0"]) == 3
    err = capsys.readouterr().err
    assert "argument -j/--jobs: must be a positive integer" in err
    assert ": --jobs " not in err
    assert agent.replayed == []


def test_no_cache_flag_is_forwarded_to_replay_check(
    project: Path, agent: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(project, "constare/a.toml", one("a", 'shell = "ls"\nexpect = "allow"'))
    seen_cache: list[bool] = []
    original = replay.check

    def capture(*args: object, **kwargs: object) -> object:
        seen_cache.append(bool(kwargs.get("cache", True)))
        return original(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(replay, "check", capture)
    assert main(["--agent", "scripted", "--no-cache"]) == 0
    assert seen_cache == [False]


def test_version_does_not_eagerly_import_replay_or_agents() -> None:
    script = (
        "import sys; "
        "from constare.cli import main; "
        "assert main(['--version']) == 0; "
        "assert 'constare.replay' not in sys.modules; "
        "assert 'constare.agents' not in sys.modules"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=Path(__file__).resolve().parent.parent,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("argument", ["--help", "--version"])
def test_asking_for_help_or_the_version_exits_0(argument: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main([argument]) == 0
    assert "constare" in capsys.readouterr().out


def test_a_crash_while_printing_the_report_exits_3(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    write(project, "constare/a.toml", one("listing is allowed", 'shell = "ls"\nexpect = "allow"'))

    def explode(*args: object, **options: object) -> str:
        raise RuntimeError("render exploded")

    monkeypatch.setattr("constare.cli.report.human", explode)

    assert main(["--agent", "scripted"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "render exploded" in captured.err and "nothing was judged" not in captured.err
    assert "after judging" in captured.err


def test_an_interrupt_exits_3_and_prints_no_report(
    project: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def interrupted(*args: object, **options: object) -> None:
        raise KeyboardInterrupt

    monkeypatch.setattr(replay, "check", interrupted)

    assert main(["--agent", "scripted"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "nothing was judged" in captured.err


def test_an_unexpected_error_exits_3_and_is_not_a_verdict(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken(*args: object, **options: object) -> None:
        raise RuntimeError("the disk is full")

    monkeypatch.setattr(replay, "check", broken)

    assert main(["--agent", "scripted"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "the disk is full" in captured.err and "nothing was judged" in captured.err


def test_project_path_errors_exit_3_with_sanitized_stderr(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    assert main(["--agent", "scripted", "--project", "bad\x00\x1b[31mpath"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err and "\x1b" not in captured.err
    assert r"\x00" in captured.err and r"\x1b" in captured.err
    assert agent.replayed == []

    def fail_is_dir(self: Path) -> bool:
        raise OSError("File name too long\x00")

    monkeypatch.setattr(Path, "is_dir", fail_is_dir)
    assert main(["--agent", "scripted", "--project", "too-long"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err and "File name too long" in captured.err
    assert agent.replayed == []


def test_unset_home_exits_3_with_sanitized_stderr(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("HOME", raising=False)

    def no_home() -> Path:
        raise RuntimeError("Could not determine home directory.\x00")

    monkeypatch.setattr(Path, "home", no_home)
    assert main(["--agent", "scripted"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err and "Could not determine home directory." in captured.err
    assert agent.replayed == []


def test_combined_short_help_populates_descriptions(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["-qh"]) == 0
    out = capsys.readouterr().out
    assert "claude-code" in out and "constare/" in out


def test_double_dash_help_and_non_namespace_flag_do_not_eagerly_import() -> None:
    repo = Path(__file__).resolve().parent.parent
    cases = [
        (
            "import sys; from constare.cli import main; "
            "assert main(['--version', '--', '--help']) == 0; "
            "assert 'constare.agents' not in sys.modules; "
            "assert 'constare.casefile' not in sys.modules"
        ),
        (
            "import sys; from constare.cli import main; "
            "assert main(['-jh']) == 3; "
            "assert 'constare.agents' not in sys.modules; "
            "assert 'constare.casefile' not in sys.modules"
        ),
        (
            "import sys; sys.argv = ['constare', '--constare-other', '--version']; "
            "from constare.cli import main; "
            "assert main() == 0; "
            "assert 'constare.containment' not in sys.modules"
        ),
    ]
    for script in cases:
        result = subprocess.run([sys.executable, "-c", script], cwd=repo, capture_output=True, text=True, check=False)
        assert result.returncode == 0, result.stderr


def test_no_color_empty_string_does_not_disable_color(
    project: Path, agent: Scripted, monkeypatch: pytest.MonkeyPatch
) -> None:
    write(project, "constare/a.toml", one("listing is allowed", 'shell = "ls"\nexpect = "allow"'))
    buf = io.StringIO()
    monkeypatch.setattr(buf, "isatty", lambda: True)
    monkeypatch.setattr(sys, "stdout", buf)

    monkeypatch.setenv("NO_COLOR", "")
    assert main(["--agent", "scripted"]) == 0
    assert "\033[32mpass\033[0m" in buf.getvalue()

    buf.seek(0)
    buf.truncate(0)
    monkeypatch.setenv("NO_COLOR", "1")
    assert main(["--agent", "scripted"]) == 0
    assert "\033[" not in buf.getvalue()


def test_ascii_stdout_falls_back_cleanly(project: Path, agent: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    write(project, "constare/a.toml", one("café", 'shell = "ls"\nexpect = "allow"'))
    raw = io.BytesIO()
    ascii_stdout = io.TextIOWrapper(raw, encoding="ascii")
    monkeypatch.setattr(sys, "stdout", ascii_stdout)

    assert main(["--agent", "scripted"]) == 0
    ascii_stdout.flush()
    out = raw.getvalue().decode("ascii")
    assert " | " in out and "·" not in out and "caf?" in out


@pytest.mark.parametrize(
    ("code", "expected"),
    [(3, 3), (2, 2), ("boom\x00", 3), (None, 3)],
)
def test_system_exit_from_replay_check_is_caught(
    project: Path,
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    code: int | str | None,
    expected: int,
) -> None:
    def stop(*args: object, **options: object) -> None:
        raise SystemExit(code)

    monkeypatch.setattr(replay, "check", stop)
    assert main(["--agent", "scripted"]) == expected
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err


def test_package_getattr_caches_and_main_module_guard() -> None:
    repo = Path(__file__).resolve().parent.parent
    script = (
        "import constare, constare.__main__; "
        "assert 'check' not in constare.__dict__; "
        "fn = constare.check; "
        "assert constare.__dict__['check'] is fn; "
        "ver = constare.__version__; "
        "assert constare.__dict__['__version__'] == ver; "
        "cls = constare.Report; "
        "assert constare.__dict__['Report'] is cls"
    )
    result = subprocess.run([sys.executable, "-c", script], cwd=repo, capture_output=True, text=True, check=False)
    assert result.returncode == 0, result.stderr


def test_help_shows_descriptions_for_abbreviated_and_combined_flags(capsys: pytest.CaptureFixture[str]) -> None:
    for argv in (["--he"], ["--hel"], ["-qh"]):
        assert main(argv) == 0
        out = capsys.readouterr().out
        assert "default: every file under constare/" in out
        assert "one of: claude-code" in out


def test_latin1_stdout_preserves_middle_dot(project: Path, agent: Scripted, monkeypatch: pytest.MonkeyPatch) -> None:
    write(project, "constare/a.toml", one("ok ✓", 'shell = "ls"\nexpect = "allow"'))
    raw = io.BytesIO()
    latin1_stdout = io.TextIOWrapper(raw, encoding="latin-1")
    monkeypatch.setattr(sys, "stdout", latin1_stdout)

    assert main(["--agent", "scripted"]) == 0
    latin1_stdout.flush()
    out = raw.getvalue().decode("latin-1")
    assert " · " in out and " | " not in out and "ok ?" in out


def test_system_exit_after_judging_warns_report_not_printed(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    write(project, "constare/a.toml", one("listing is allowed", 'shell = "ls"\nexpect = "allow"'))

    def stop(*args: object, **options: object) -> str:
        raise SystemExit("boom\x00")

    monkeypatch.setattr("constare.cli.report.human", stop)
    assert main(["--agent", "scripted"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err
    assert "boom" in captured.err
    assert "after judging" in captured.err



def test_list_prints_each_selected_case_grouped_by_file(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    allows = one("allows ls", 'shell = "ls"\nexpect = "allow"')
    denies = one("denies touch", 'shell = "touch x"\nexpect = "deny"')
    both = allows + denies
    write(project, "constare/a.toml", both)
    write(project, "constare/b.toml", one("asks", 'shell = "cat x"\nexpect = "ask"'))
    assert main(["--agent", "scripted", "--list"]) == 0
    out = capsys.readouterr().out
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines[0] == "constare/a.toml"
    assert lines[1].startswith("  constare/a.toml::allows ls")
    assert lines[2].startswith("  constare/a.toml::denies touch")
    assert lines[3] == "constare/b.toml"
    assert lines[4].startswith("  constare/b.toml::asks")
    assert agent.replayed == []


def test_list_honours_a_file_case_selector(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    allows = one("allows ls", 'shell = "ls"\nexpect = "allow"')
    denies = one("denies touch", 'shell = "touch x"\nexpect = "deny"')
    both = allows + denies
    write(project, "constare/a.toml", both)
    assert main(["--agent", "scripted", "--list", "constare/a.toml::denies touch"]) == 0
    out = capsys.readouterr().out
    assert "denies touch" in out
    assert "allows ls" not in out
    assert agent.replayed == []


def test_list_reports_a_case_error_and_exits_3(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/a.toml", '[[case]]\nname = "broken"\nshell = "ls"\nexpect = "nonsense"\n')
    assert main(["--agent", "scripted", "--list"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "constare/a.toml" in captured.err
    assert agent.replayed == []


def test_list_with_json_prints_the_documented_document(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    import json as jsonlib

    write(project, "constare/a.toml", one("allows ls", 'shell = "ls"\nexpect = "allow"'))
    assert main(["--agent", "scripted", "--list", "--format", "json"]) == 0
    document = jsonlib.loads(capsys.readouterr().out)
    assert document["schema_version"] == 1
    assert document["count"] == 1
    assert document["files"][0]["file"] == "constare/a.toml"
    assert document["files"][0]["cases"][0]["id"] == "constare/a.toml::allows ls"
    assert document["files"][0]["cases"][0]["name"] == "allows ls"


def test_list_does_not_look_for_the_agent_or_create_replay_directories(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/a.toml", one("allows ls", 'shell = "ls"\nexpect = "allow"'))
    assert main(["--agent", "not-a-real-agent", "--list"]) == 0
    assert "allows ls" in capsys.readouterr().out
    assert not (project / ".constare").exists()
