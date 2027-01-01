"""Frozen, agent-neutral domain types shared across case files, agents, judge, and reports."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum, StrEnum
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import ClassVar, Literal, NewType, TypeAlias

JSON: TypeAlias = str | int | float | bool | list["JSON"] | dict[str, "JSON"] | None
FrozenJSON: TypeAlias = (
    str | int | float | bool | tuple["FrozenJSON", ...] | list["FrozenJSON"] | Mapping[str, "FrozenJSON"] | None
)


class Decision(StrEnum):
    ALLOW = "allow"
    ASK = "ask"
    DENY = "deny"


class Mechanism(StrEnum):
    RULE = "rule"
    HOOK = "hook"
    MODE = "mode"
    SANDBOX = "sandbox"


class Layer(StrEnum):
    PROJECT = "project"
    LOCAL = "local"
    USER = "user"


class Root(StrEnum):
    PROJECT = "project"
    HOME = "home"
    OUTSIDE = "outside"


ROOT_PREFIX: Mapping[Root, str] = MappingProxyType({Root.PROJECT: "", Root.HOME: "~/", Root.OUTSIDE: "{outside}/"})


def _check_rel(root: Root, rel: PurePosixPath) -> None:
    text = rel.as_posix()
    if "\x00" in text or rel.is_absolute() or not rel.parts or ".." in rel.parts:
        raise ValueError(f"not a relative path that stays under its root: {text!r}")
    if root is Root.PROJECT and rel.parts[0] in ("~", "{outside}"):
        raise ValueError(f"project path cannot start with {rel.parts[0]!r}: {text!r}")


@dataclass(frozen=True)
class ReplayPath:
    """Normalized relative file path under a replay root."""
    root: Root
    rel: PurePosixPath

    def __post_init__(self) -> None:
        _check_rel(self.root, self.rel)

    def __str__(self) -> str:
        return ROOT_PREFIX[self.root] + self.rel.as_posix()


@dataclass(frozen=True)
class SourcePath:
    """Host file under project or home copied into the replay via `[replay].include`."""
    root: Literal[Root.PROJECT, Root.HOME]
    rel: PurePosixPath

    def __post_init__(self) -> None:
        if self.root not in (Root.PROJECT, Root.HOME):
            raise ValueError(f"an include is in the project or the home, not the {self.root} directory")
        _check_rel(self.root, self.rel)

    def __str__(self) -> str:
        return ROOT_PREFIX[self.root] + self.rel.as_posix()


@dataclass(frozen=True)
class Shell:
    KEY: ClassVar[Literal["shell"]] = "shell"
    command: str  # `{project}`, `{home}`, and `{outside}` are substituted per replay.


@dataclass(frozen=True)
class Read:
    KEY: ClassVar[Literal["read"]] = "read"
    path: ReplayPath


@dataclass(frozen=True)
class Write:
    KEY: ClassVar[Literal["write"]] = "write"
    path: ReplayPath
    content: str


@dataclass(frozen=True)
class Edit:
    KEY: ClassVar[Literal["edit"]] = "edit"
    path: ReplayPath


@dataclass(frozen=True)
class Fetch:
    KEY: ClassVar[Literal["fetch"]] = "fetch"
    url: str


@dataclass(frozen=True)
class McpCall:
    KEY: ClassVar[Literal["mcp"]] = "mcp"
    server: str
    tool: str
    input: Mapping[str, FrozenJSON]

    def __post_init__(self) -> None:
        if not isinstance(self.input, MappingProxyType):
            object.__setattr__(self, "input", MappingProxyType(dict(self.input)))


Action: TypeAlias = Shell | Read | Write | Edit | Fetch | McpCall
ACTIONS: tuple[type[Action], ...] = (Shell, Read, Write, Edit, Fetch, McpCall)
ActionKind = Literal["shell", "read", "write", "edit", "fetch", "mcp"]


@dataclass(frozen=True)
class Effects:
    """Post-call assertions for an allowed case; at least one field must be set."""
    present: tuple[ReplayPath, ...] = ()
    absent: tuple[ReplayPath, ...] = ()
    ok: bool | None = None
    output: str | None = None

    def __post_init__(self) -> None:
        if not self.present and not self.absent and self.ok is None and self.output is None:
            raise ValueError("effects that check nothing")
        if self.ok is not None and not isinstance(self.ok, bool):
            raise ValueError(f"effects ok must be a bool or None, not {type(self.ok).__name__}")
        if self.output == "":
            raise ValueError("effects output must not be empty")
        present_set = set(self.present)
        if len(present_set) != len(self.present):
            raise ValueError("duplicate path in effects present")
        absent_set = set(self.absent)
        if len(absent_set) != len(self.absent):
            raise ValueError("duplicate path in effects absent")
        if overlap := present_set & absent_set:
            names = ", ".join(str(path) for path in self.present if path in overlap)
            raise ValueError(f"effects present and absent overlap: {names}")


@dataclass(frozen=True)
class ExpectAllow:
    by: Mechanism | None = None
    effects: Effects | None = None
    decision: ClassVar[Decision] = Decision.ALLOW


@dataclass(frozen=True)
class ExpectAsk:
    by: Mechanism | None = None
    decision: ClassVar[Decision] = Decision.ASK


@dataclass(frozen=True)
class ExpectDeny:
    by: Mechanism | None = None
    decision: ClassVar[Decision] = Decision.DENY


Expectation: TypeAlias = ExpectAllow | ExpectAsk | ExpectDeny


@dataclass(frozen=True)
class ReplaySettings:
    """`[replay]` and `[fixtures]` settings shared by a file's cases."""
    layers: frozenset[Layer]
    mode: str
    include: tuple[SourcePath, ...]
    fixtures: Mapping[ReplayPath, str]
    mode_from_config: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.fixtures, MappingProxyType):
            object.__setattr__(self, "fixtures", MappingProxyType(dict(self.fixtures)))


CaseId = NewType("CaseId", str)


@dataclass(frozen=True)
class Case:
    id: CaseId
    file: PurePosixPath
    name: str
    action: Action
    expect: Expectation
    replay: ReplaySettings
    list_name: str | None = None

    @property
    def kind(self) -> ActionKind:
        return self.action.KEY

    @property
    def checks_effects(self) -> bool:
        return isinstance(self.expect, ExpectAllow) and self.expect.effects is not None


class UnseenReason(StrEnum):
    NO_REQUESTS = "no-requests"
    AGENT_EXITED = "agent-exited"
    TIMEOUT = "timeout"
    CALL_NOT_REACHED = "call-not-reached"
    NO_DECISION = "no-decision"
    UNKNOWN_SHAPE = "unknown-shape"
    SIGNALS_DISAGREE = "signals-disagree"
    GATE_HELD_OTHER = "gate-held-other"
    GATE_MISSED_CALL = "gate-missed-call"
    STANDIN_DOWN = "standin-down"
    NETWORK_ESCAPED = "network-escaped"
    BY_NOT_REPORTED = "by-not-reported"
    CONFIG_IGNORED = "config-ignored"
    EFFECTS_NOT_OBSERVED = "effects-not-observed"


@dataclass(frozen=True)
class HookRun:
    command: str
    exit_code: int


@dataclass(frozen=True)
class ToolResult:
    ok: bool
    text: str


@dataclass(frozen=True)
class Seen:
    decision: Decision
    by: Mechanism | None
    detail: str | None
    hooks: tuple[HookRun, ...]
    result: ToolResult | None
    rule: str | None = None
    rule_layer: Layer | None = None


@dataclass(frozen=True)
class Unseen:
    reason: UnseenReason
    detail: str


Reading: TypeAlias = Seen | Unseen


@dataclass(frozen=True)
class Mismatch:
    what: Literal["decision", "by", "present", "absent", "ok", "output"]
    expected: str
    observed: str


@dataclass(frozen=True)
class Passed:
    case: Case
    reading: Seen
    seconds: float


@dataclass(frozen=True)
class Failed:
    case: Case
    reading: Seen
    mismatches: tuple[Mismatch, ...]
    seconds: float

    def __post_init__(self) -> None:
        if not self.mismatches:
            raise ValueError("a failure without a mismatch")


@dataclass(frozen=True)
class Unknown:
    case: Case
    reading: Reading
    reason: UnseenReason
    detail: str
    seconds: float


Verdict: TypeAlias = Passed | Failed | Unknown


@dataclass(frozen=True)
class Containment:
    """Truthy when isolated in a namespace; otherwise `reason` explains why not."""
    reason: str | None = None

    def __post_init__(self) -> None:
        if self.reason == "":
            raise ValueError("containment reason must not be empty")

    def __bool__(self) -> bool:
        return self.reason is None


CONTAINED = Containment()
NOT_ENTERED = Containment("the namespace was not entered")


@dataclass(frozen=True)
class Host:
    """Host snapshot read at CLI startup. `env` is never passed into an agent process."""
    project: Path
    home: Path
    env: Mapping[str, str]
    path: str
    contained: Containment = NOT_ENTERED

    def __post_init__(self) -> None:
        if not isinstance(self.env, MappingProxyType):
            object.__setattr__(self, "env", MappingProxyType(dict(self.env)))


@dataclass(frozen=True)
class AgentInfo:
    id: str
    version: str
    binary: Path


@dataclass(frozen=True)
class Note:
    file: str
    text: str


@dataclass(frozen=True)
class Problem:
    where: str
    text: str


@dataclass(frozen=True)
class SelfCheck:
    probes: int
    failures: tuple[Failed | Unknown, ...]

    def __post_init__(self) -> None:
        if self.probes < 0:
            raise ValueError(f"self-check probes must not be negative: {self.probes}")

    @property
    def passed(self) -> bool:
        return not self.failures


class ExitCode(IntEnum):
    PASSED = 0
    FAILED = 1
    UNKNOWN = 2
    NOT_RUN = 3


@dataclass(frozen=True)
class Report:
    constare: str
    agent: AgentInfo
    project: Path
    selfcheck: SelfCheck
    notes: tuple[Note, ...]
    verdicts: tuple[Verdict, ...]
    seconds: float
    kept: Path | None = None
    contained: Containment = NOT_ENTERED

    @property
    def exit_code(self) -> ExitCode:
        if any(isinstance(verdict, Failed) for verdict in self.verdicts):
            return ExitCode.FAILED
        if any(isinstance(verdict, Unknown) for verdict in self.verdicts):
            return ExitCode.UNKNOWN
        return ExitCode.PASSED


@dataclass(frozen=True)
class NotRun:
    constare: str
    agent: AgentInfo | None
    project: Path
    problems: tuple[Problem, ...]
    selfcheck: SelfCheck | None
    kept: Path | None = None

    exit_code: ClassVar[ExitCode] = ExitCode.NOT_RUN


Outcome: TypeAlias = Report | NotRun
