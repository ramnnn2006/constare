"""Check that a coding agent enforces the permission rules and hooks you wrote."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .model import ExitCode, NotRun, Outcome, Report
    from .replay import check
    from .version import __version__

__all__ = ["ExitCode", "NotRun", "Outcome", "Report", "__version__", "check"]


def __getattr__(name: str) -> object:
    value: object
    if name == "__version__":
        from .version import __version__

        value = __version__
    elif name == "check":
        from .replay import check

        value = check
    elif name in {"ExitCode", "NotRun", "Outcome", "Report"}:
        from . import model

        value = getattr(model, name)
    else:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return list(__all__)
