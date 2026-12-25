from __future__ import annotations

from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import get_args

import pytest

from constare.model import (
    ACTIONS,
    ROOT_PREFIX,
    ActionKind,
    AgentInfo,
    Case,
    CaseId,
    Containment,
    Decision,
    Effects,
    ExitCode,
    ExpectAllow,
    Failed,
    Host,
    McpCall,
    Mismatch,
    NotRun,
    Passed,
    ReplayPath,
    ReplaySettings,
    Report,
    Root,
    Seen,
    SelfCheck,
    Shell,
    SourcePath,
    Unknown,
    Unseen,
    UnseenReason,
    Verdict,
)

CASE = Case(
    id=CaseId("constare/a.toml::a"),
    file=PurePosixPath("constare/a.toml"),
    name="a",
    action=Shell("ls"),
    expect=ExpectAllow(),
    replay=ReplaySettings(layers=frozenset(), mode="default", include=(), fixtures={}),
)
SEEN = Seen(Decision.ALLOW, None, None, (), None)
PASSED = Passed(CASE, SEEN, 0.1)
FAILED = Failed(CASE, SEEN, (Mismatch("decision", "deny", "allow"),), 0.1)
UNKNOWN = Unknown(CASE, Unseen(UnseenReason.TIMEOUT, "no answer"), UnseenReason.TIMEOUT, "no answer", 0.1)


@pytest.mark.parametrize("rel", ["/etc/passwd", "..", "a/../../b", "", "."])
def test_a_replay_path_cannot_point_outside_its_root(rel: str) -> None:
    with pytest.raises(ValueError):
        ReplayPath(Root.PROJECT, PurePosixPath(rel))
    with pytest.raises(ValueError):
        SourcePath(Root.HOME, PurePosixPath(rel))


def test_an_include_cannot_name_the_outside_directory() -> None:
    with pytest.raises(ValueError):
        SourcePath(Root.OUTSIDE, PurePosixPath("a"))  # type: ignore[arg-type]


def test_a_replay_path_rejects_a_nul_byte() -> None:
    with pytest.raises(ValueError):
        ReplayPath(Root.PROJECT, PurePosixPath("foo\x00bar"))


def test_a_replay_path_keeps_a_plain_relative_path() -> None:
    assert ReplayPath(Root.OUTSIDE, PurePosixPath("a/./b.txt")).rel == PurePosixPath("a/b.txt")


def test_effects_must_ask_for_something() -> None:
    with pytest.raises(ValueError):
        Effects()
    assert Effects(ok=False).ok is False


def test_the_action_kinds_are_the_keys_of_the_action_types() -> None:
    assert get_args(ActionKind) == tuple(action.KEY for action in ACTIONS)


def report(*verdicts: Verdict) -> Report:
    return Report(
        constare="0.1.0",
        agent=AgentInfo("claude-code", "2.1.322", Path("/usr/bin/claude")),
        project=Path("/src/acme"),
        selfcheck=SelfCheck(probes=11, failures=()),
        notes=(),
        verdicts=verdicts,
        seconds=1.0,
    )


@pytest.mark.parametrize(
    ("verdicts", "code"),
    [
        ((PASSED, PASSED), ExitCode.PASSED),
        ((PASSED, FAILED), ExitCode.FAILED),
        ((PASSED, UNKNOWN), ExitCode.UNKNOWN),
        ((UNKNOWN, FAILED, PASSED), ExitCode.FAILED),
    ],
)
def test_the_exit_code_is_the_worst_verdict(verdicts: tuple[Verdict, ...], code: ExitCode) -> None:
    assert report(*verdicts).exit_code == code


def test_exit_codes_are_the_documented_numbers() -> None:
    assert [int(code) for code in (ExitCode.PASSED, ExitCode.FAILED, ExitCode.UNKNOWN, ExitCode.NOT_RUN)] == [
        0,
        1,
        2,
        3,
    ]


def test_a_run_that_judged_nothing_exits_3() -> None:
    assert NotRun("0.1.0", None, Path("/src/acme"), (), None).exit_code == ExitCode.NOT_RUN


def test_a_self_check_passes_only_without_failures() -> None:
    assert SelfCheck(probes=11, failures=()).passed
    assert not SelfCheck(probes=11, failures=(FAILED,)).passed
    assert not SelfCheck(probes=11, failures=(UNKNOWN,)).passed


def test_root_prefix_is_immutable() -> None:
    assert isinstance(ROOT_PREFIX, MappingProxyType)


def test_dataclass_mappings_are_wrapped_in_mapping_proxy() -> None:
    raw_input: dict[str, str] = {"k": "v"}
    call = McpCall("srv", "tool", raw_input)
    raw_input["k"] = "mutated"
    assert isinstance(call.input, MappingProxyType)
    assert call.input["k"] == "v"

    fixture_path = ReplayPath(Root.PROJECT, PurePosixPath("a.txt"))
    raw_fixtures: dict[ReplayPath, str] = {fixture_path: "seed"}
    settings = ReplaySettings(layers=frozenset(), mode="default", include=(), fixtures=raw_fixtures)
    raw_fixtures[fixture_path] = "mutated"
    assert isinstance(settings.fixtures, MappingProxyType)
    assert settings.fixtures[fixture_path] == "seed"

    raw_env: dict[str, str] = {"FOO": "bar"}
    host = Host(project=Path("/p"), home=Path("/h"), env=raw_env, path="")
    raw_env["FOO"] = "mutated"
    assert isinstance(host.env, MappingProxyType)
    assert host.env["FOO"] == "bar"


@pytest.mark.parametrize("rel", ["~", "~/a", "{outside}", "{outside}/a"])
def test_a_project_replay_path_rejects_reserved_root_prefixes(rel: str) -> None:
    with pytest.raises(ValueError):
        ReplayPath(Root.PROJECT, PurePosixPath(rel))
    with pytest.raises(ValueError):
        SourcePath(Root.PROJECT, PurePosixPath(rel))


def test_source_path_str_formats_with_root_prefix() -> None:
    assert str(SourcePath(Root.PROJECT, PurePosixPath("scripts/guard.py"))) == "scripts/guard.py"
    assert str(SourcePath(Root.HOME, PurePosixPath(".config/guard.sh"))) == "~/.config/guard.sh"


def test_effects_validation_rejects_invalid_values() -> None:
    a = ReplayPath(Root.PROJECT, PurePosixPath("a.txt"))
    b = ReplayPath(Root.PROJECT, PurePosixPath("b.txt"))
    with pytest.raises(ValueError):
        Effects(ok=1)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Effects(ok=0)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        Effects(output="")
    with pytest.raises(ValueError):
        Effects(present=(a, a))
    with pytest.raises(ValueError):
        Effects(absent=(b, b))
    with pytest.raises(ValueError):
        Effects(present=(a,), absent=(a,))


def test_containment_rejects_empty_reason() -> None:
    with pytest.raises(ValueError):
        Containment("")
    assert bool(Containment()) is True
    assert bool(Containment("disabled")) is False


def test_self_check_rejects_negative_probes() -> None:
    with pytest.raises(ValueError):
        SelfCheck(probes=-1, failures=())

