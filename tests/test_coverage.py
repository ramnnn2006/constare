"""Static coverage must work without an agent, sandbox or network."""

import json
from pathlib import Path

import pytest

from constare import cli
from constare.agents.claude_code import _config, coverage

from .support import case, host, write


@pytest.fixture(autouse=True)
def isolated_managed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(_config, "MANAGED_SETTINGS", tmp_path / "managed.json")


@pytest.mark.parametrize(
    ("action", "hit", "miss"),
    [
        ('shell = "git status"', "Bash(git:*)", "Bash(gi:*)"),
        ('shell = "git status"', "Bash(git status)", "Bash(git)"),
        ('shell = "git log"', "Bash(git *)", "Bash(git l*)"),
        ('shell = "cat {project}/secret.txt"', "Bash(cat:*)", "Bash(cat path/secret.txt)"),
        ('shell = "cat {home}/key"', "Bash(cat *)", "Bash(cat {home}/key)"),
        ('shell = "cat {outside}/data"', "Bash(cat:*)", "Bash(ca:*)"),
        ('shell = "cat {project}/x && pwd"', "Bash", "Bash(cat:*)"),
        ('shell = "cat {unknown}/x"', "Bash", "Bash(cat:*)"),
        ('shell = "git status && curl x"', "Bash", "Bash(curl:*)"),
        ('read = "secrets/sub/key"', "Read(./secrets/**)", "Read(./secret/**)"),
        ('read = "src/sub/file.py"', "Read(./src/sub/*.py)", "Read(./src/*.py)"),
        ('read = "~/key"', "Read(~/key)", "Read(./key)"),
        ('write = "x"', "Write(./x)", "Edit(./x)"),
        ('edit = "x"', "Edit(./x)", "Edit(./y)"),
        ('fetch = "https://EXAMPLE.com/path"', "WebFetch(domain:example.com)", "WebFetch(domain:ample.com)"),
        ('mcp = "tools.list"', "mcp__tools__list", "mcp__other__list"),
        ('mcp = "tools.list"', "mcp__tools", "mcp__tool"),
        ('mcp = "tools.list"', "mcp__tools__*", "mcp__other__*"),
    ],
)
def test_matches(action: str, hit: str, miss: str) -> None:
    call = case(f'[[case]]\nname = "call"\n{action}\nexpect = "allow"').action
    assert coverage.matches(hit, call)
    assert not coverage.matches(miss, call)


def test_example_and_new_deny(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    example = Path(__file__).parents[1] / "examples" / "acme-api"
    for path in (example / "constare").glob("*.toml"):
        write(tmp_path, f"constare/{path.name}", path.read_text(encoding="utf-8"))
    settings = (example / ".claude/settings.json").read_text(encoding="utf-8")
    path = write(tmp_path, ".claude/settings.json", settings)
    args = ["--project", str(tmp_path), "--coverage"]
    assert cli.main(args) == 0
    output = capsys.readouterr().out
    assert "9/9 covered (100%) across 17 cases" in output
    assert "PreToolUse hook #1" in output
    data = json.loads(settings)
    for rules in data["permissions"].values():
        for rule in rules:
            assert rule in output
    data["permissions"]["deny"].append("Read(./missing)")
    path.write_text(json.dumps(data), encoding="utf-8")
    assert cli.main([*args, "--min-coverage", "91", "--format", "json"]) == 1
    report = json.loads(capsys.readouterr().out)["coverage"]
    assert report["percent"] == 90
    assert report["exit_code"] == 1
    assert [r["pattern"] for r in report["entries"] if r["status"] == "uncovered"] == ["Read(./missing)"]
    assert cli.main([*args, "--min-coverage", "90"]) == 0


def test_only_files_loading_a_layer_can_cover_it(tmp_path: Path) -> None:
    h = host(tmp_path, {"CLAUDE_CONFIG_DIR": str(tmp_path / "custom")})
    rule = '{"permissions":{"deny":["Bash(ls)"]}}'
    write(h.project, ".claude/settings.json", rule)
    write(h.project, ".claude/settings.local.json", "malformed but never loaded")
    write(tmp_path, "custom/settings.json", rule)
    write(tmp_path, "managed.json", rule)
    project = case('[[case]]\nname="one"\nshell="pwd"\nexpect="ask"', "one.toml")
    user = case('[replay]\nlayers=["user"]\n[[case]]\nname="two"\nshell="ls"\nexpect="deny"', "two.toml")
    rows = coverage.measure(h, [project, user])
    assert {row.layer: status for row, status in rows.items()} == {
        "project": "uncovered",
        "user": "covered",
        "managed": "covered",
    }
    assert len(rows) == 3


@pytest.mark.parametrize("include", [".claude/settings.local.json", ".claude"])
def test_included_settings_affect_threshold(tmp_path: Path, include: str) -> None:
    h = host(tmp_path)
    write(h.project, ".claude/settings.local.json", '{"permissions":{"deny":["Read"]}}')
    write(
        h.project,
        "constare/test.toml",
        f"""
[replay]
layers = []
include = ["{include}"]
[[case]]
name = "shell only"
shell = "pwd"
expect = "allow"
""",
    )
    text, code = coverage.render(h, [], machine=False, minimum=100)
    assert code == 1
    assert "local  " in text and "0/1 covered" in text


def test_home_include_overrides_custom_user_settings(tmp_path: Path) -> None:
    h = host(tmp_path, {"CLAUDE_CONFIG_DIR": str(tmp_path / "custom")})
    write(tmp_path, "custom/settings.json", '{"permissions":{"deny":["Read"]}}')
    write(h.home, ".claude/settings.json", '{"permissions":{"deny":["Bash"]}}')
    sample = case("""
[replay]
layers = ["user"]
include = ["~/.claude"]
[[case]]
name = "included"
shell = "pwd"
expect = "deny"
""")
    rows = coverage.measure(h, [sample])
    assert [(row.layer, row.pattern, status) for row, status in rows.items()] == [("user", "Bash", "covered")]


def test_fixture_overrides_disk_and_include(tmp_path: Path) -> None:
    h = host(tmp_path)
    write(h.project, ".claude/settings.json", '{"permissions":{"deny":["Read"]}}')
    sample = case("""[replay]
include = [".claude"]
[fixtures]
".claude/settings.json" = '{"permissions":{"deny":["Bash"]}}'
[[case]]
name="fixture"
shell="pwd"
expect="deny"
""")
    rows = coverage.measure(h, [sample])
    assert [(row.pattern, status) for row, status in rows.items()] == [("Bash", "covered")]


def test_hooks_require_explicit_expectation_and_unambiguous_match(tmp_path: Path) -> None:
    h = host(tmp_path)
    groups = [{"matcher": m, "hooks": [{"type": "command", "command": "true"}]} for m in ("Read|Bash", "Bash", "Edit")]
    write(h.project, ".claude/settings.json", json.dumps({"hooks": {"PreToolUse": groups}}))
    sample = '[[case]]\nname="test"\nshell="pwd"\nexpect="deny"'
    assert list(coverage.measure(h, [case(sample)]).values()) == ["uncovered"] * 3
    assert list(coverage.measure(h, [case(sample + '\nby="hook"')]).values()) == [
        "possibly covered",
        "possibly covered",
        "uncovered",
    ]


def test_bad_settings_fail_instead_of_hiding_gaps(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(tmp_path, "constare/tests.toml", '[[case]]\nname="test"\nshell="pwd"\nexpect="deny"')
    write(tmp_path, ".claude/settings.json", "invalid")
    assert cli.main(["--coverage", "--project", str(tmp_path)]) == 3
    assert "settings.json" in capsys.readouterr().err


@pytest.mark.parametrize("args", [["--min-coverage", "50"], ["--coverage", "--min-coverage", "101"]])
def test_threshold_usage(args: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    assert cli.main(args) == 3
    assert "--min-coverage requires" in capsys.readouterr().err


def test_selector_and_local_layer(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = write(
        tmp_path,
        "constare/test.toml",
        """
[replay]
layers = ["local"]
[[case]]
name = "selected"
read = "x"
expect = "ask"
[[case]]
name = "excluded"
shell = "pwd"
expect = "allow"
""",
    )
    write(tmp_path, ".claude/settings.local.json", '{"permissions":{"allow":["Bash"]}}')
    args = ["--coverage", "--project", str(tmp_path), f"{path}::selected"]
    assert cli.main(args) == 0
    output = capsys.readouterr().out
    assert "local  " in output and "0/1 covered" in output and "uncovered" in output


def test_complex_hook_does_not_count_toward_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    write(tmp_path, "constare/test.toml", '[[case]]\nname="test"\nshell="pwd"\nexpect="deny"\nby="hook"')
    group = {"matcher": "^Bash$", "hooks": [{"type": "command", "command": "true"}]}
    write(tmp_path, ".claude/settings.json", json.dumps({"hooks": {"PermissionRequest": [group]}}))
    assert cli.main(["--coverage", "--project", str(tmp_path), "--min-coverage", "1"]) == 1
    output = capsys.readouterr().out
    assert "possibly covered" in output and "0/1 covered" in output
