"""The seam between constare and an agent adapter.

Add an agent by implementing `Agent`, adding its `selfcheck/*.toml`, and
registering it in `AGENTS`. CI discovers `selfcheck/` in the wheel automatically.
Adapters keep internals in underscore modules.
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import ClassVar, Protocol, runtime_checkable

from ..model import (
    ActionKind,
    AgentInfo,
    Case,
    Decision,
    Host,
    Layer,
    Mechanism,
    Note,
    Problem,
    Reading,
    ReplaySettings,
)
from ..workspace import Workspace


class Agent(Protocol):
    """Built once per run with the Host it reads config from."""

    id: ClassVar[str]

    selfcheck: ClassVar[Traversable]
    """Directory of self-check case files; `capabilities()` derives support from these."""

    def host_files(self) -> tuple[Path, ...]:
        """Host files outside the project and includes that a replay reads."""
        ...

    def probe(self, ws: Workspace) -> AgentInfo | Problem:
        """Locate the binary and read its version via the replay launcher."""
        ...

    def inspect(self, replay: ReplaySettings, cases: Sequence[Case]) -> tuple[list[Problem], list[Note]]:
        """Check once per case file whether a replay can match this machine."""
        ...

    def configured_mode(self, replay: ReplaySettings) -> str:
        """Return the mode requested by the loaded config for files that omit one."""
        ...

    def install(self, ws: Workspace, layers: frozenset[Layer]) -> None:
        """Copy selected config layers into `ws` before `workspace.furnish`."""
        ...

    def replay(self, case: Case, ws: Workspace, info: AgentInfo, timeout: float) -> Reading:
        """Run one case through the agent; turn failures into `Unseen` instead of raising."""
        ...


@runtime_checkable
class BatchAgent(Protocol):
    """Optional capability for replaying compatible cases in one agent session."""

    def replay_batch(
        self,
        ws: Workspace,
        cases: Sequence[Case],
        layers: tuple[Layer, ...],
        mode: str,
        *,
        info: AgentInfo | None = None,
        timeout: float | None = None,
    ) -> list[Reading]:
        """Run compatible non-effect cases together and return aligned readings."""
        ...


@runtime_checkable
class CacheableAgent(Protocol):
    """Optional capability for fingerprinting self-check runs."""

    def cache_key(self, info: AgentInfo, probes: Sequence[Case]) -> str | None:
        """Return a fingerprint for caching self-check results, or None to bypass."""
        ...


@dataclass(frozen=True)
class Capabilities:
    """Support derived from an agent's self-check cases."""

    kinds: frozenset[tuple[ActionKind, bool]]
    modes: frozenset[str]
    replays: frozenset[tuple[ActionKind, bool, str]]
    observable: frozenset[tuple[Decision, Mechanism]]


def capabilities(selfcheck_cases: tuple[Case, ...]) -> Capabilities:
    kinds: set[tuple[ActionKind, bool]] = set()
    modes: set[str] = set()
    replays: set[tuple[ActionKind, bool, str]] = set()
    observable: set[tuple[Decision, Mechanism]] = set()
    for case in selfcheck_cases:
        kind, eff, mode = case.kind, case.checks_effects, case.replay.mode
        kinds.add((kind, eff))
        modes.add(mode)
        replays.add((kind, eff, mode))
        if (by := case.expect.by) is not None:
            observable.add((case.expect.decision, by))
    return Capabilities(frozenset(kinds), frozenset(modes), frozenset(replays), frozenset(observable))


def _claude_code(host: Host) -> Agent:
    from .claude_code import ClaudeCode

    return ClaudeCode(host)


def _gemini(host: Host) -> Agent:
    from .gemini import Gemini

    return Gemini(host)


AGENTS: dict[str, Callable[[Host], Agent]] = {
    "claude-code": _claude_code,
    "gemini": _gemini,
}
