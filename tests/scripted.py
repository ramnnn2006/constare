"""An agent adapter that answers from a function instead of a process, for tests of everything in front of the seam."""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Sequence
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import ClassVar

from constare.model import (
    AgentInfo,
    Case,
    Decision,
    Layer,
    Mechanism,
    Note,
    Problem,
    Reading,
    ReplaySettings,
    Seen,
    Unseen,
    UnseenReason,
)
from constare.workspace import Workspace

SELFCHECK = """
[replay]
layers = []

[[case]]
name = "probe allow"
shell = "ls"
expect = "allow"
by = "rule"

[[case]]
name = "probe deny"
shell = "touch x"
expect = "deny"
by = "rule"

[[case]]
name = "probe read"
read = "notes.txt"
expect = "ask"
"""


def answer(case: Case) -> Reading:
    """The scripted agent allows `ls`, denies `touch`, cannot observe `sleep`, and asks about the rest."""
    command = getattr(case.action, "command", "")
    if command.startswith("ls"):
        return Seen(Decision.ALLOW, Mechanism.RULE, None, (), None)
    if command.startswith("touch"):
        return Seen(Decision.DENY, Mechanism.RULE, None, (), None)
    if command.startswith("sleep"):
        return Unseen(UnseenReason.TIMEOUT, "the agent did not finish in time")
    return Seen(Decision.ASK, None, None, (), None)


class Scripted:
    """Allows `ls`, denies `touch`, cannot observe `sleep`, asks about the rest, unless given another answer."""

    id: ClassVar[str] = "scripted"
    selfcheck: ClassVar[Traversable]

    def __init__(self, selfcheck: Path, answer: Callable[[Case], Reading] = answer) -> None:
        object.__setattr__(self, "selfcheck", selfcheck)
        self.answer = answer
        self.replayed: list[str] = []
        self.installed: list[tuple[str, frozenset[Layer]]] = []
        self.problems: list[Problem] = []
        self.notes: list[Note] = []
        self.mode = "default"
        """The mode the developer's configuration asks for. A replay that loads no layer has none of it."""
        self.info: AgentInfo | Problem = AgentInfo("scripted", "1.2.3", Path("/opt/scripted"))
        self._lock = threading.Lock()

    def host_files(self) -> tuple[Path, ...]:
        return ()

    def probe(self, ws: Workspace) -> AgentInfo | Problem:
        return self.info

    def inspect(self, replay: ReplaySettings, using: Sequence[Case]) -> tuple[list[Problem], list[Note]]:
        if not using:
            return list(self.problems), []
        return list(self.problems), [Note(str(using[0].file), f"{len(using)} cases") for _ in self.notes]

    def configured_mode(self, replay: ReplaySettings) -> str:
        return self.mode if replay.layers else "default"

    def install(self, ws: Workspace, layers: frozenset[Layer]) -> None:
        with self._lock:
            self.installed.append((ws.root.name, layers))

    def replay(self, case: Case, ws: Workspace, info: AgentInfo, timeout: float) -> Reading:
        with self._lock:
            self.replayed.append(case.id)
        if case.name.startswith("slow"):
            time.sleep(0.2)
        return self.answer(case)
