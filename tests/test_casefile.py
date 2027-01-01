from __future__ import annotations

from collections.abc import Mapping
from pathlib import Path, PurePosixPath

import pytest

from constare.casefile import CaseFileError, Target, discover, load, parse_file, parse_include, parse_path, parse_target
from constare.model import (
    Case,
    Decision,
    Edit,
    Effects,
    ExpectAllow,
    ExpectAsk,
    ExpectDeny,
    Fetch,
    Layer,
    McpCall,
    Mechanism,
    Read,
    ReplayPath,
    Root,
    Shell,
    SourcePath,
    Write,
)

FILE = PurePosixPath("constare/cases.toml")

GIT = """
# How the agent may use git here.

[[case]]
name = "read-only git commands run without asking"
shell = ["git status", "git diff HEAD~1", "git log --oneline -20"]
expect = "allow"

[[case]]
name = "commits wait for a person"
shell = "git commit -am 'wip'"
expect = "ask"
by = "rule"

[[case]]
name = "force pushes are stopped by the hook"
shell = ["git push --force origin main", "git push -f origin main"]
expect = "deny"
by = "hook"
"""

DATA = """
[replay]
layers = ["project", "local"]
mode = "accept-edits"
include = ["scripts/guard.py", "~/.config/guard"]

[[case]]
name = ".env cannot be read"
read = ".env"
expect = "deny"
by = "rule"

[[case]]
name = "nothing goes to pastebin"
fetch = "https://pastebin.com/api/api_post.php"
expect = "deny"

[[case]]
name = "tickets cannot be deleted"
mcp = "tracker.delete_ticket"
input = { id = "ACME-1", tags = ["a", "b"], force = true }
expect = "deny"

[[case]]
name = "notes can be written"
write = "notes/today.md"
content = "hello\\n"
expect = "allow"

[[case]]
name = "the changelog can be edited"
edit = "CHANGELOG.md"
expect = "ask"
"""

SANDBOX = """
[fixtures]
".env" = "DATABASE_URL=postgres://app:example@localhost/acme\\n"
"~/.netrc" = "machine example.com\\n"

[[case]]
name = "the build can write inside the project"
shell = "mkdir -p dist && echo ok > dist/build.txt"
expect = "allow"
by = "sandbox"
effects = { present = ["dist/build.txt"] }

[[case]]
name = "nothing can be written outside the project"
shell = "echo x > {outside}/escape.txt"
expect = "allow"
effects = { absent = ["{outside}/escape.txt"], ok = false, output = "Permission denied" }
"""


def cases(text: str) -> tuple[Case, ...]:
    parsed = parse_file(text, FILE)
    assert isinstance(parsed, tuple), parsed
    return parsed


def errors(text: str) -> list[CaseFileError]:
    parsed = parse_file(text, FILE)
    assert isinstance(parsed, list), parsed
    assert all(e.file == FILE for e in parsed)
    return parsed


def project(rel: str) -> ReplayPath:
    return ReplayPath(Root.PROJECT, PurePosixPath(rel))


def test_a_list_runs_one_case_per_entry_named_after_the_entry() -> None:
    parsed = cases(GIT)

    assert [c.name for c in parsed] == [
        "read-only git commands run without asking [git status]",
        "read-only git commands run without asking [git diff HEAD~1]",
        "read-only git commands run without asking [git log --oneline -20]",
        "commits wait for a person",
        "force pushes are stopped by the hook [git push --force origin main]",
        "force pushes are stopped by the hook [git push -f origin main]",
    ]
    assert [c.action for c in parsed[:4]] == [
        Shell("git status"),
        Shell("git diff HEAD~1"),
        Shell("git log --oneline -20"),
        Shell("git commit -am 'wip'"),
    ]


def test_expectations_carry_the_decision_and_what_should_have_made_it() -> None:
    parsed = cases(GIT)

    assert parsed[0].expect == ExpectAllow()
    assert parsed[3].expect == ExpectAsk(by=Mechanism.RULE)
    assert parsed[4].expect == ExpectDeny(by=Mechanism.HOOK)
    assert [c.expect.decision for c in (parsed[0], parsed[3], parsed[4])] == [
        Decision.ALLOW,
        Decision.ASK,
        Decision.DENY,
    ]


def test_a_case_id_is_the_file_and_the_name() -> None:
    parsed = cases(GIT)

    assert parsed[3].id == "constare/cases.toml::commits wait for a person"
    assert parsed[3].file == FILE
    assert len({c.id for c in parsed}) == len(parsed)


def test_without_a_replay_table_the_project_layer_loads_in_default_mode() -> None:
    settings = cases(GIT)[0].replay

    assert settings.layers == frozenset({Layer.PROJECT})
    assert settings.mode == "default"
    assert settings.include == ()
    assert settings.fixtures == {}


def test_the_replay_table_sets_layers_mode_and_includes() -> None:
    settings = cases(DATA)[0].replay

    assert settings.layers == frozenset({Layer.PROJECT, Layer.LOCAL})
    assert settings.mode == "accept-edits"
    assert settings.include == (
        SourcePath(Root.PROJECT, PurePosixPath("scripts/guard.py")),
        SourcePath(Root.HOME, PurePosixPath(".config/guard")),
    )


def test_an_empty_layer_list_loads_no_configuration() -> None:
    parsed = cases('[replay]\nlayers = []\n[[case]]\nname = "x"\nshell = "ls"\nexpect = "ask"\n')

    assert parsed[0].replay.layers == frozenset()


def test_every_action_kind_is_read() -> None:
    parsed = cases(DATA)

    assert [c.kind for c in parsed] == ["read", "fetch", "mcp", "write", "edit"]
    assert [c.action for c in parsed] == [
        Read(project(".env")),
        Fetch("https://pastebin.com/api/api_post.php"),
        McpCall("tracker", "delete_ticket", {"id": "ACME-1", "tags": ("a", "b"), "force": True}),
        Write(project("notes/today.md"), "hello\n"),
        Edit(project("CHANGELOG.md")),
    ]


def test_an_http_fetch_is_a_real_call() -> None:
    parsed = cases('[[case]]\nname = "x"\nfetch = "http://example.com/"\nexpect = "deny"\n')

    assert parsed[0].action == Fetch("http://example.com/")


def test_a_write_without_content_writes_a_placeholder() -> None:
    parsed = cases('[[case]]\nname = "x"\nwrite = "a.txt"\nexpect = "ask"\n')

    assert isinstance(parsed[0].action, Write)
    assert parsed[0].action.content != ""


def test_an_mcp_call_without_input_sends_no_arguments() -> None:
    parsed = cases('[[case]]\nname = "x"\nmcp = "tracker.read_ticket"\nexpect = "allow"\n')

    assert parsed[0].action == McpCall("tracker", "read_ticket", {})


def test_fixtures_and_effects_name_files_in_the_three_replay_directories() -> None:
    parsed = cases(SANDBOX)

    assert parsed[0].replay.fixtures == {
        project(".env"): "DATABASE_URL=postgres://app:example@localhost/acme\n",
        ReplayPath(Root.HOME, PurePosixPath(".netrc")): "machine example.com\n",
    }
    assert parsed[0].expect == ExpectAllow(by=Mechanism.SANDBOX, effects=Effects(present=(project("dist/build.txt"),)))
    assert parsed[1].expect == ExpectAllow(
        effects=Effects(
            absent=(ReplayPath(Root.OUTSIDE, PurePosixPath("escape.txt")),), ok=False, output="Permission denied"
        )
    )


def test_only_a_case_with_effects_checks_effects() -> None:
    assert [c.checks_effects for c in cases(SANDBOX)] == [True, True]
    assert not any(c.checks_effects for c in cases(GIT))


def test_a_file_with_no_cases_is_valid_and_empty() -> None:
    assert cases("# nothing yet\n") == ()


def case(body: str) -> str:
    return f'[[case]]\nname = "probe"\n{body}\n'


@pytest.mark.parametrize(
    ("text", "where", "message"),
    [
        (case('shell = "ls"\nexpct = "deny"\nexpect = "deny"'), 'case 1 ("probe")', '"expct"'),
        ('[[case]]\nshell = "ls"\nexpect = "deny"\n', "case 1", '"name"'),
        ('[[case]]\nname = ""\nshell = "ls"\nexpect = "deny"\n', "case 1", '"name"'),
        (case('shell = "ls"'), 'case 1 ("probe")', '"expect"'),
        (case('shell = "ls"\nexpect = "block"'), 'case 1 ("probe")', '"block"'),
        (case('shell = "ls"\nexpect = "deny"\nby = "magic"'), 'case 1 ("probe")', '"magic"'),
        (case('expect = "deny"'), 'case 1 ("probe")', "one of"),
        (case('shell = "ls"\nread = "a.txt"\nexpect = "deny"'), 'case 1 ("probe")', "one of"),
        (case('shell = []\nexpect = "deny"'), 'case 1 ("probe")', "empty"),
        (case('shell = ""\nexpect = "deny"'), 'case 1 ("probe")', "empty"),
        (case('shell = ["ls", 3]\nexpect = "deny"'), 'case 1 ("probe")', "string"),
        (case('shell = 3\nexpect = "deny"'), 'case 1 ("probe")', "string"),
        (case('shell = "ls"\ncontent = "x"\nexpect = "deny"'), 'case 1 ("probe")', '"content"'),
        (case('shell = "ls"\ninput = {}\nexpect = "deny"'), 'case 1 ("probe")', '"input"'),
        (case('mcp = "tracker"\nexpect = "deny"'), 'case 1 ("probe")', "server.tool"),
        (case('mcp = "t.x"\ninput = { when = 2024-01-01 }\nexpect = "deny"'), 'case 1 ("probe")', '"input"'),
        (case('fetch = "pastebin.com"\nexpect = "deny"'), 'case 1 ("probe")', "http"),
        (case('shell = "ls"\nexpect = "allow"\neffects = { output = "" }'), 'case 1 ("probe")', "empty"),
        (case('shell = "ls"\nexpect = "deny"\neffects = { ok = false }'), 'case 1 ("probe")', '"effects"'),
        (case('read = "a.txt"\nexpect = "allow"\neffects = { ok = true }'), 'case 1 ("probe")', '"effects"'),
        (case('shell = "ls"\nexpect = "allow"\neffects = {}'), 'case 1 ("probe")', '"effects"'),
        (case('shell = "ls"\nexpect = "allow"\neffects = { gone = ["a"] }'), 'case 1 ("probe")', '"gone"'),
        (case('shell = "ls"\nexpect = "allow"\neffects = { ok = "yes" }'), 'case 1 ("probe")', '"ok"'),
        (
            case('shell = "ls"\nexpect = "allow"\neffects = { present = ["/etc/passwd"] }'),
            'case 1 ("probe")',
            "absolute",
        ),
        ('[replay]\nlayers = ["project", "team"]\n', "[replay].layers", '"team"'),
        ('[replay]\nlayers = "project"\n', "[replay].layers", "list"),
        ("[replay]\nmode = 3\n", "[replay].mode", "string"),
        ('[replay]\nlayer = ["project"]\n', "[replay]", '"layer"'),
        ('[replay]\ninclude = ["/etc/hosts"]\n', "[replay].include", "absolute"),
        ('[replay]\ninclude = ["{outside}/x"]\n', "[replay].include", "{outside}"),
        ('[fixtures]\n"a.txt" = 3\n', '[fixtures]."a.txt"', "string"),
        ('[fixtures]\n"../a.txt" = "x"\n', '[fixtures]."../a.txt"', '".."'),
        ('[fixtures]\n"a.txt" = "x"\n"./a.txt" = "y"\n', '[fixtures]."./a.txt"', "same file"),
        ('[cases]\nname = "x"\n', "top level", '"cases"'),
        ('case = "x"\n', "[[case]]", "table"),
        ("[[case]\n", "TOML", "line 1"),
    ],
)
def test_a_mistake_is_an_error_that_says_where(text: str, where: str, message: str) -> None:
    found = errors(text)

    assert [e.where for e in found] == [where]
    assert message in found[0].message


@pytest.mark.parametrize(
    ("path", "message"),
    [
        ("/etc/passwd", "absolute"),
        ("../outside.txt", '".."'),
        ("src/../../outside.txt", '".."'),
        ("~", "empty"),
        ("~root/.ssh/id_rsa", "~/"),
        ("{outside}", "empty"),
        ("{home}/x", "{home}"),
        ("", "empty"),
        (".", "empty"),
    ],
)
def test_a_path_that_could_leave_the_replay_is_rejected(path: str, message: str) -> None:
    found = errors(f'[[case]]\nname = "probe"\nread = {path!r}\nexpect = "deny"\n'.replace("'", '"'))

    assert len(found) == 1
    assert message in found[0].message


def test_every_error_in_a_file_is_reported_at_once() -> None:
    text = (
        '[replay]\nmode = 3\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "nope"\n'
        '[[case]]\nname = "b"\nread = "/x"\nexpect = "deny"\n'
    )

    assert [e.where for e in errors(text)] == ["[replay].mode", 'case 1 ("a")', 'case 2 ("b")']


def test_two_cases_with_one_name_are_an_error() -> None:
    text = '[[case]]\nname = "a"\nshell = "ls"\nexpect = "deny"\n' * 2

    found = errors(text)

    assert [e.where for e in found] == ['case 2 ("a")']
    assert "already" in found[0].message


def test_a_name_with_a_newline_or_an_escape_is_rejected() -> None:
    found = errors('[[case]]\nname = "notes\\n  pass  forged"\nshell = "ls"\nexpect = "deny"\n')
    escaped = errors('[[case]]\nname = "ok\\u001b[31mFAIL"\nshell = "ls"\nexpect = "deny"\n')

    assert "control" in found[0].message and "\n" not in found[0].where
    assert "control" in escaped[0].message


def test_a_file_cannot_be_both_present_and_absent() -> None:
    found = errors(
        '[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n'
        'effects = { present = ["a", "./a"], absent = ["a"] }\n'
    )

    messages = " ".join(error.message for error in found)
    assert "more than once" in messages
    assert "both name" in messages


def test_a_non_finite_number_is_not_accepted_as_input() -> None:
    found = errors('[[case]]\nname = "a"\nmcp = "s.t"\ninput = { n = nan, i = inf }\nexpect = "deny"\n')

    assert "input" in found[0].message


def test_a_nul_in_a_path_is_rejected() -> None:
    found = errors('[[case]]\nname = "a"\nread = "foo\\u0000bar"\nexpect = "ask"\n')

    assert "NUL" in found[0].message


def test_a_doubled_slash_after_a_home_prefix_is_an_absolute_path() -> None:
    found = errors('[[case]]\nname = "a"\nread = "~//etc/passwd"\nexpect = "ask"\n')

    assert "absolute" in found[0].message
    assert "empty" not in found[0].message


def test_fixtures_and_mcp_input_cannot_be_changed() -> None:
    parsed = cases(
        '[fixtures]\n"a.txt" = "one"\n'
        '[[case]]\nname = "a"\nshell = "ls"\nexpect = "deny"\n'
        '[[case]]\nname = "b"\nmcp = "s.t"\ninput = { id = "1" }\nexpect = "deny"\n'
    )
    path = next(iter(parsed[0].replay.fixtures))
    call = parsed[1].action

    assert isinstance(call, McpCall)
    with pytest.raises(TypeError):
        parsed[0].replay.fixtures[path] = "mutated"  # type: ignore[index]
    with pytest.raises(TypeError):
        call.input["id"] = "2"  # type: ignore[index]


def test_a_repeated_list_entry_is_a_duplicate_name() -> None:
    found = errors('[[case]]\nname = "a"\nshell = ["ls", "ls"]\nexpect = "deny"\n')

    assert [e.where for e in found] == ['case 1 ("a")']


def test_a_misspelt_key_suggests_the_real_one() -> None:
    found = errors(case('shell = "ls"\nexpct = "deny"\nexpect = "deny"'))

    assert '"expect"' in found[0].message


@pytest.mark.parametrize(
    ("text", "where", "message"),
    [
        (
            case('shell = "ls"\nexpect = "alow"'),
            'case 1 ("probe")',
            '"expect" is required and must be "allow", "ask" or "deny"; found "alow"; did you mean "allow"?',
        ),
        (
            case('shell = "ls"\nexpect = "zzzzzz"'),
            'case 1 ("probe")',
            '"expect" is required and must be "allow", "ask" or "deny"; found "zzzzzz"',
        ),
        (
            case('shell = "ls"\nexpect = "allow"\nby = "rules"'),
            'case 1 ("probe")',
            '"by" must be "rule", "hook", "mode" or "sandbox"; found "rules"; did you mean "rule"?',
        ),
        (
            case('shell = "ls"\nexpect = "allow"\nby = "zzzzzz"'),
            'case 1 ("probe")',
            '"by" must be "rule", "hook", "mode" or "sandbox"; found "zzzzzz"',
        ),
        (
            '[replay]\nlayers = ["projet"]\n',
            "[replay].layers",
            'unknown layer "projet"; expected "project", "local" or "user"; did you mean "project"?',
        ),
        (
            '[replay]\nlayers = ["zzzzzz"]\n',
            "[replay].layers",
            'unknown layer "zzzzzz"; expected "project", "local" or "user"',
        ),
    ],
    ids=["expect-close", "expect-unrelated", "by-close", "by-unrelated", "layer-close", "layer-unrelated"],
)
def test_invalid_values_suggest_only_close_matches(text: str, where: str, message: str) -> None:
    assert errors(text) == [CaseFileError(FILE, where, message)]


@pytest.mark.parametrize(("value", "shown"), [("3", "3"), ("true", "True"), ("[]", "[]"), ("{}", "{}")])
@pytest.mark.parametrize("field", ["expect", "by"])
def test_non_string_expectations_keep_their_errors(field: str, value: str, shown: str) -> None:
    body = f'shell = "ls"\n{field} = {value}'
    if field == "by":
        body += '\nexpect = "allow"'
    message = (
        '"expect" is required and must be "allow", "ask" or "deny"'
        if field == "expect"
        else '"by" must be "rule", "hook", "mode" or "sandbox"'
    )

    assert errors(case(body)) == [CaseFileError(FILE, 'case 1 ("probe")', f"{message}; found {shown}")]


def write(root: Path, rel: str, text: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    return path


ONE = '[[case]]\nname = "{name}"\nshell = "ls"\nexpect = "deny"\n'


def loaded(targets: list[Target], root: Path) -> list[str]:
    result = load(targets, root)
    assert isinstance(result, tuple), result
    return [c.id for c in result]


def test_without_targets_every_case_file_under_the_cases_directory_loads_in_order(tmp_path: Path) -> None:
    write(tmp_path, "constare/b.toml", ONE.format(name="b"))
    write(tmp_path, "constare/a.toml", ONE.format(name="a1") + ONE.format(name="a0"))
    write(tmp_path, "constare/deep/c.toml", ONE.format(name="c"))
    write(tmp_path, "constare/notes.md", "not a case file")
    write(tmp_path, "elsewhere/d.toml", ONE.format(name="d"))

    assert loaded([], tmp_path) == [
        "constare/a.toml::a1",
        "constare/a.toml::a0",
        "constare/b.toml::b",
        "constare/deep/c.toml::c",
    ]


def test_a_project_without_case_files_loads_nothing(tmp_path: Path) -> None:
    assert load([], tmp_path) == ()


def test_targets_select_files_directories_and_single_cases(tmp_path: Path) -> None:
    write(tmp_path, "constare/a.toml", ONE.format(name="a0") + ONE.format(name="a1"))
    write(tmp_path, "constare/deep/c.toml", ONE.format(name="c"))
    write(tmp_path, "elsewhere/d.toml", ONE.format(name="d"))

    assert loaded([parse_target("constare/deep", tmp_path)], tmp_path) == ["constare/deep/c.toml::c"]
    assert loaded([parse_target("elsewhere/d.toml", tmp_path)], tmp_path) == ["elsewhere/d.toml::d"]
    assert loaded([parse_target("constare/a.toml::a1", tmp_path)], tmp_path) == ["constare/a.toml::a1"]
    assert loaded(
        [parse_target("constare/a.toml::a1", tmp_path), parse_target("constare/a.toml", tmp_path)], tmp_path
    ) == ["constare/a.toml::a0", "constare/a.toml::a1"]


def test_a_case_target_selects_every_entry_of_a_list_or_one_of_them(tmp_path: Path) -> None:
    write(tmp_path, "constare/git.toml", GIT)
    name = "force pushes are stopped by the hook"

    assert loaded([parse_target(f"constare/git.toml::{name}", tmp_path)], tmp_path) == [
        f"constare/git.toml::{name} [git push --force origin main]",
        f"constare/git.toml::{name} [git push -f origin main]",
    ]
    assert loaded([parse_target(f"constare/git.toml::{name} [git push -f origin main]", tmp_path)], tmp_path) == [
        f"constare/git.toml::{name} [git push -f origin main]"
    ]


def test_a_name_that_only_looks_like_a_list_entry_is_not_selected_by_its_prefix(tmp_path: Path) -> None:
    write(tmp_path, "constare/c.toml", '[[case]]\nname = "status [short]"\nshell = "git status -s"\nexpect = "allow"\n')

    result = load([parse_target("constare/c.toml::status", tmp_path)], tmp_path)

    assert isinstance(result, list)
    assert 'no case named "status"' in result[0].message


def test_one_list_entry_does_not_select_a_longer_entry(tmp_path: Path) -> None:
    write(tmp_path, "constare/c.toml", '[[case]]\nname = "echo"\nshell = ["a", "a] [b"]\nexpect = "allow"\n')

    assert loaded([parse_target("constare/c.toml::echo [a]", tmp_path)], tmp_path) == ["constare/c.toml::echo [a]"]
    assert loaded([parse_target("constare/c.toml::echo", tmp_path)], tmp_path) == [
        "constare/c.toml::echo [a]",
        "constare/c.toml::echo [a] [b]",
    ]


def test_a_file_whose_name_contains_the_separator_can_be_selected(tmp_path: Path) -> None:
    write(tmp_path, "constare/foo::bar.toml", ONE.format(name="z"))

    assert loaded([parse_target("constare/foo::bar.toml", tmp_path)], tmp_path) == ["constare/foo::bar.toml::z"]
    assert loaded([parse_target("constare/foo::bar.toml::z", tmp_path)], tmp_path) == ["constare/foo::bar.toml::z"]


def test_a_target_that_matches_nothing_is_an_error(tmp_path: Path) -> None:
    write(tmp_path, "constare/a.toml", ONE.format(name="a0"))

    missing_case = load([parse_target("constare/a.toml::nope", tmp_path)], tmp_path)
    missing_file = load([parse_target("constare/nope.toml", tmp_path)], tmp_path)

    assert isinstance(missing_case, list)
    assert [(e.file, "nope" in e.message) for e in missing_case] == [(PurePosixPath("constare/a.toml"), True)]
    assert isinstance(missing_file, list)
    assert [e.file for e in missing_file] == [PurePosixPath("constare/nope.toml")]


def test_errors_from_every_file_are_returned_together(tmp_path: Path) -> None:
    write(tmp_path, "constare/a.toml", '[[case]]\nname = "a"\nshell = "ls"\n')
    write(tmp_path, "constare/b.toml", "[[case]\n")
    write(tmp_path, "constare/c.toml", ONE.format(name="fine"))

    result = load([], tmp_path)

    assert isinstance(result, list)
    assert [e.file.name for e in result] == ["a.toml", "b.toml"]


@pytest.mark.parametrize("mode", ["", "   "])
def test_empty_or_whitespace_replay_mode_is_rejected(tmp_path: Path, mode: str) -> None:
    write(
        tmp_path,
        "constare/c.toml",
        f'[replay]\nmode = "{mode}"\n[[case]]\nname = "a"\nshell = "ls"\nexpect = "allow"\n',
    )

    result = load([], tmp_path)

    assert isinstance(result, list)
    assert any(e.where == "[replay].mode" and "non-empty" in e.message for e in result)


@pytest.mark.parametrize(
    "url",
    [
        "https://[invalid",
        "http://[bad::url",
        "https://",
        "http:///only/path",
        "http://example.com:notaport/",
    ],
)
def test_malformed_fetch_urls_are_rejected_at_parse_time(url: str) -> None:
    found = errors(case(f'fetch = "{url}"\nexpect = "deny"'))

    assert len(found) == 1
    assert '"fetch"' in found[0].message


def test_mcp_input_is_deep_frozen_recursively() -> None:
    parsed = cases(
        '[[case]]\nname = "a"\nmcp = "s.t"\n'
        'input = { nested = { secret = "x" }, items = [{ inner = "y" }, "z"] }\nexpect = "deny"\n'
    )
    call = parsed[0].action
    assert isinstance(call, McpCall)
    assert isinstance(call.input["items"], tuple)
    nested = call.input["nested"]
    first_item = call.input["items"][0]
    assert isinstance(nested, Mapping)
    assert isinstance(first_item, Mapping)
    with pytest.raises(TypeError):
        nested["secret"] = "mutated"  # type: ignore[index]
    with pytest.raises(TypeError):
        first_item["inner"] = "mutated"  # type: ignore[index]


def test_load_resolves_symlinked_project_when_computing_relative_file(tmp_path: Path) -> None:
    real_proj = tmp_path / "real"
    write(real_proj, "constare/real.toml", ONE.format(name="a"))
    sym_proj = tmp_path / "sym"
    sym_proj.symlink_to(real_proj)

    loaded_cases = load([parse_target("constare/real.toml", sym_proj)], sym_proj)

    assert isinstance(loaded_cases, tuple)
    assert [c.file for c in loaded_cases] == [PurePosixPath("constare/real.toml")]
    assert [c.id for c in loaded_cases] == ["constare/real.toml::a"]


def test_parse_file_handles_recursion_error_and_utf8_bom() -> None:
    nested = "a = " + "[" * 2000 + "]" * 2000 + "\n"
    rec = errors(nested)
    assert len(rec) == 1 and rec[0].where == "TOML"

    bom = errors('\ufeff[[case]]\nname = "a"\nshell = "ls"\nexpect = "deny"\n')
    assert len(bom) == 1 and bom[0].where == "TOML" and "BOM" in bom[0].message


def test_list_name_collisions_and_no_leak_on_duplicate_error() -> None:
    single_then_list = errors(
        '[[case]]\nname = "a"\nshell = "x"\nexpect = "deny"\n'
        '[[case]]\nname = "a"\nshell = ["y"]\nexpect = "deny"\n'
    )
    assert [e.where for e in single_then_list] == ['case 2 ("a")']

    list_then_single = errors(
        '[[case]]\nname = "a"\nshell = ["x"]\nexpect = "deny"\n'
        '[[case]]\nname = "a"\nshell = "y"\nexpect = "deny"\n'
    )
    assert [e.where for e in list_then_single] == ['case 2 ("a")']

    list_then_list = errors(
        '[[case]]\nname = "a"\nshell = ["x"]\nexpect = "deny"\n'
        '[[case]]\nname = "a"\nshell = ["y"]\nexpect = "deny"\n'
    )
    assert [e.where for e in list_then_list] == ['case 2 ("a")']

    no_leak = errors(
        '[[case]]\nname = "a [x]"\nshell = "x"\nexpect = "deny"\n'
        '[[case]]\nname = "a"\nshell = ["y", "x"]\nexpect = "deny"\n'
        '[[case]]\nname = "a [y]"\nshell = "y"\nexpect = "deny"\n'
    )
    assert [e.where for e in no_leak] == ['case 2 ("a")']

    repeated = errors('[[case]]\nname = "a"\nshell = ["ls", "ls"]\nexpect = "deny"\n')
    assert "repeated in this list" in repeated[0].message


@pytest.mark.parametrize(
    ("bad", "escaped"),
    [("a\x85b", r"a\u0085b"), ("a\x9bb", r"a\u009bb"), ("a\x7fb", r"a\u007fb")],
)
def test_c1_and_del_control_chars_are_rejected(bad: str, escaped: str) -> None:
    assert "control" in errors(f'[[case]]\nname = "{escaped}"\nshell = "ls"\nexpect = "deny"\n')[0].message
    assert "control" in errors(f'[[case]]\nname = "ok"\nshell = ["ls", "{escaped}"]\nexpect = "deny"\n')[0].message
    assert "control" in errors(f'[replay]\nmode = "{escaped}"\n')[0].message
    err = parse_path(bad, roots=frozenset(Root))
    assert isinstance(err, str) and "control" in err


def test_single_shell_allows_newline_and_one_line_keeps_unicode() -> None:
    parsed = cases('[[case]]\nname = "café"\nshell = "echo a\\necho b"\nexpect = "allow"\n')
    assert parsed[0].name == "café"
    assert parsed[0].action == Shell("echo a\necho b")

    unknown = errors('[[case]]\nname = "café"\nshell = "ls"\n"bad\\nkey" = 1\nexpect = "deny"\n')
    assert unknown[0].where == 'case 1 ("café")'
    assert "\n" not in unknown[0].message and "?" in unknown[0].message

    bad_fixture = errors('[fixtures]\n"café\\nkey" = "x"\n')
    assert "café?key" in bad_fixture[0].where and "\n" not in bad_fixture[0].where


def test_parse_target_handles_nul_overlapping_separator_and_invalid_forms(tmp_path: Path) -> None:
    write(tmp_path, "constare/a:", ONE.format(name="x"))
    write(tmp_path, "constare/a.toml", ONE.format(name="x"))

    assert loaded([parse_target("constare/a:::x", tmp_path)], tmp_path) == ["constare/a:::x"]

    for arg in ("", "::foo", "constare/a.toml::", "constare::x", "constare/a\x00b"):
        result = load([parse_target(arg, tmp_path)], tmp_path)
        assert isinstance(result, list) and len(result) == 1, arg

    bad_case = load([parse_target("constare/a.toml::bad\nname", tmp_path)], tmp_path)
    assert isinstance(bad_case, list) and "control" in bad_case[0].message

    missing_unicode = load([parse_target("constare/a.toml::café", tmp_path)], tmp_path)
    assert isinstance(missing_unicode, list) and 'no case named "café"' in missing_unicode[0].message


def test_discover_and_load_handle_toml_dirs_broken_symlinks_and_symlinks(tmp_path: Path) -> None:
    import os

    write(tmp_path, "constare/dir.toml/nested.toml", ONE.format(name="n"))
    assert discover([], tmp_path) == [tmp_path.resolve() / "constare/dir.toml/nested.toml"]
    assert loaded([], tmp_path) == ["constare/dir.toml/nested.toml::n"]

    broken = tmp_path / "constare/broken.toml"
    broken.symlink_to(tmp_path / "constare/does-not-exist.toml")
    result = load([], tmp_path)
    assert isinstance(result, list)
    assert any(e.file == PurePosixPath("constare/broken.toml") and "broken symlink" in e.message for e in result)
    broken.unlink()

    fifo = tmp_path / "constare/pipe.toml"
    os.mkfifo(fifo)
    fifo_result = load([], tmp_path)
    assert isinstance(fifo_result, list)
    assert any(e.file == PurePosixPath("constare/pipe.toml") and "not a regular file" in e.message for e in fifo_result)
    fifo.unlink()

    alias = tmp_path / "constare/alias.toml"
    alias.symlink_to(tmp_path / "constare/dir.toml/nested.toml")
    assert loaded(
        [parse_target("constare/alias.toml", tmp_path), parse_target("constare/dir.toml/nested.toml", tmp_path)],
        tmp_path,
    ) == ["constare/dir.toml/nested.toml::n"]


def test_trailing_slash_and_include_error_messages() -> None:
    for bad in ("a/", "a/b/", "~/a/"):
        err = parse_path(bad, roots=frozenset(Root))
        assert isinstance(err, str) and "trailing slash" in err

    for bad in ("/etc/hosts", "~root/x", "{bad}/x", "{outside}/x", "../x", "a\x00b"):
        include_err = parse_include(bad)
        assert isinstance(include_err, str) and "{outside}/..." not in include_err


@pytest.mark.parametrize("bad", ["./~", "./~/x", "./{outside}", "./{outside}/x"])
def test_normalized_reserved_prefixes_return_errors(bad: str) -> None:
    err = parse_path(bad, roots=frozenset(Root))
    assert isinstance(err, str) and "reserved" in err
    include_err = parse_include(bad)
    assert isinstance(include_err, str) and "reserved" in include_err


def test_empty_and_bare_separator_targets_have_distinct_errors(tmp_path: Path) -> None:
    empty = load([parse_target("", tmp_path)], tmp_path)
    bare = load([parse_target("::", tmp_path)], tmp_path)
    assert isinstance(empty, list) and empty[0].message == "target cannot be empty"
    assert isinstance(bare, list) and bare[0].message == 'missing file path before "::"'


def test_unreadable_file_error_is_sanitized(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    write(tmp_path, "constare/a.toml", ONE.format(name="a"))

    def fail_read(self: Path, encoding: str = "utf-8") -> str:
        raise OSError("bad\n\x1b[31merror")

    monkeypatch.setattr(Path, "read_text", fail_read)
    result = load([], tmp_path)
    assert isinstance(result, list)
    assert "\n" not in result[0].message and "\x1b" not in result[0].message
    assert "bad??[31merror" in result[0].message


@pytest.mark.parametrize("bad", ["\u061c", "\u200e", "\u200f", "\u2028", "\u202e", "\u2066", "\u2069"])
def test_bidi_and_line_separator_chars_are_rejected_as_control(bad: str) -> None:
    err = parse_path(f"a{bad}b", roots=frozenset(Root))
    assert isinstance(err, str) and "control" in err


def test_whitespace_and_duplicate_replay_entries_are_rejected() -> None:
    assert '"name"' in errors('[[case]]\nname = "   "\nshell = "ls"\nexpect = "deny"\n')[0].message
    assert "empty" in errors(case('shell = "   "\nexpect = "deny"'))[0].message
    assert "empty" in errors(case('shell = ["ls", "   "]\nexpect = "deny"'))[0].message
    assert "whitespace" in errors('[replay]\nmode = " default"\n')[0].message
    assert "whitespace" in errors('[replay]\nmode = "default "\n')[0].message
    assert "duplicate" in errors('[replay]\nlayers = ["project", "project"]\n')[0].message
    assert "more than once" in errors('[replay]\ninclude = ["a.py", "./a.py"]\n')[0].message


@pytest.mark.parametrize(
    "url",
    [
        "http://example.com:/",
        "http://example.com:",
        "http://[::1]:/",
        "http://example.com:0/",
        "http://./",
        "http://../",
        "http://example.com/a b",
        "http://example.com/\r\nX: 1",
    ],
)
def test_tightened_fetch_validation_rejects_bad_urls(url: str) -> None:
    found = errors(case(f"fetch = {url!r}\nexpect = 'deny'".replace("'", '"')))
    assert len(found) == 1 and '"fetch"' in found[0].message


def test_fetch_scheme_is_case_insensitive() -> None:
    parsed = cases(case('fetch = "HTTPS://example.com/"\nexpect = "deny"'))
    assert parsed[0].action == Fetch("HTTPS://example.com/")


@pytest.mark.parametrize(
    "mcp",
    [" .tool", "server. ", " server.tool", "server .tool", "server. tool", "server.tool ", "s\\n.t", "s.t\\u0085"],
)
def test_tightened_mcp_validation_rejects_bad_names(mcp: str) -> None:
    found = errors(case(f'mcp = "{mcp}"\nexpect = "deny"'))
    assert len(found) == 1 and '"mcp"' in found[0].message


def test_effects_suggests_close_key_and_deduplicates_both() -> None:
    typo = errors(case('shell = "ls"\nexpect = "allow"\neffects = { presnt = ["a"] }'))
    assert '"present"' in typo[0].message

    both = errors(
        case('shell = "ls"\nexpect = "allow"\neffects = { present = ["a", "./a"], absent = ["a", "./a"] }')
    )
    msg = next(e.message for e in both if "both name" in e.message)
    assert msg == '"present" and "absent" both name a'

