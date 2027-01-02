"""Rules about the package's shape that keep an agent process isolated.

Three modules are listed in MAY_START_PROCESSES: `agents/claude_code/_process.py`,
`agents/gemini/_process.py`, and `containment.py`. One module (`cli.py`) may read
the environment. Everything else receives what it needs as values, so a new code
path cannot start the agent with an inherited environment by accident.
"""

from __future__ import annotations

import ast
import functools
from collections.abc import Iterator
from pathlib import Path

import pytest

PACKAGE = Path(__file__).resolve().parent.parent / "constare"

MAY_START_PROCESSES = {"agents/claude_code/_process.py", "agents/gemini/_process.py", "containment.py"}
MAY_READ_ENVIRONMENT = {"cli.py"}

PROCESS_MODULES = {"subprocess", "multiprocessing", "pty", "asyncio.subprocess", "ctypes", "popen"}
PROCESS_OS_NAMES = ("system", "popen", "exec", "spawn", "posix_spawn", "fork", "startfile")
ENVIRONMENT_OS_NAMES = {"environ", "environb", "getenv", "getenvb", "putenv", "unsetenv"}
ENVIRONMENT_CALLS = {"expanduser", "expandvars", "home", "gettempdir", "getuser"}
DYNAMIC_CALLS = {"__import__", "eval", "exec", "import_module"}
AGENT_TEST_MODULES = {
    "test_agent_claude_code.py",
    "test_agent_contained.py",
    "test_agent_effects.py",
    "test_agent_gemini.py",
    "test_agent_launch.py",
    "test_agent_modes.py",
    "test_agent_standins.py",
}


@functools.cache
def _parse(source: str) -> ast.Module:
    return ast.parse(source)


def imported(tree: ast.Module) -> Iterator[tuple[str, str | None]]:
    """(module, name) for every import in the tree; name is None for `import module`."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                yield alias.name, None
        elif isinstance(node, ast.ImportFrom):
            for alias in node.names:
                yield "." * node.level + (node.module or ""), alias.name


def os_names(tree: ast.Module) -> Iterator[str]:
    """Every name reached through `os.` or imported from `os`."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "os":
            yield node.attr
    for module, name in imported(tree):
        if module == "os" and name is not None:
            yield name


def dynamic_calls(tree: ast.Module) -> list[str]:
    """Calls or imports that can import or run code without a normal import statement."""
    found = [
        f"imports {module} {name}"
        for module, name in imported(tree)
        if name in {"__import__", "import_module"}
    ]
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        if isinstance(node.func, ast.Name) and node.func.id in DYNAMIC_CALLS:
            found.append(node.func.id)
        elif isinstance(node.func, ast.Attribute) and node.func.attr in DYNAMIC_CALLS:
            found.append(node.func.attr)
    return found


def looked_up(tree: ast.Module, names: set[str]) -> list[str]:
    """`getattr` or `setattr` of a forbidden `os` attribute, when the name is a literal."""
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or len(node.args) < 2:
            continue
        if isinstance(node.func, ast.Name) and node.func.id in {"getattr", "setattr"}:
            called = node.func.id
        elif isinstance(node.func, ast.Attribute) and node.func.attr in {"getattr", "setattr"}:
            called = node.func.attr
        else:
            continue
        target, attr = node.args[0], node.args[1]
        if (
            isinstance(target, ast.Name)
            and target.id == "os"
            and isinstance(attr, ast.Constant)
            and attr.value in names
        ):
            found.append(f"{called} os.{attr.value}")
    return found


def starts_processes(source: str) -> list[str]:
    tree = _parse(source)
    found = [
        f"imports {module}"
        for module, name in imported(tree)
        if any(module == target or module.startswith(f"{target}.") for target in PROCESS_MODULES)
        or (name is not None and f"{module}.{name}" in PROCESS_MODULES)
    ]
    found += [f"uses os.{attr}" for attr in os_names(tree) if attr.startswith(PROCESS_OS_NAMES)]
    found += dynamic_calls(tree)
    found += looked_up(tree, set(PROCESS_OS_NAMES))
    return found


def reads_environment(source: str) -> list[str]:
    tree = _parse(source)
    found = [f"uses os.{attr}" for attr in os_names(tree) if attr in ENVIRONMENT_OS_NAMES]
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ENVIRONMENT_CALLS:
            found.append(f"calls .{node.func.attr}()")
    found += dynamic_calls(tree)
    found += looked_up(tree, ENVIRONMENT_OS_NAMES)
    return found


def reaches_into_an_adapter(name: str, source: str) -> list[str]:
    """Imports of underscore modules, except an adapter importing its own with `from . import`."""
    inside_adapter = name.startswith("agents/") and name.count("/") >= 2
    found = []
    for module, imported_name in imported(_parse(source)):
        own = inside_adapter and module.startswith(".") and not module.startswith("..")
        segments = [s for s in module.split(".") if s] + ([imported_name] if imported_name else [])
        if not own and any(s.startswith("_") and not s.startswith("__") for s in segments):
            found.append(f"imports {module} {imported_name or ''}".strip())
    return found


@functools.cache
def _package_sources() -> tuple[tuple[str, str], ...]:
    return tuple(
        (path.relative_to(PACKAGE).as_posix(), path.read_text(encoding="utf-8"))
        for path in sorted(PACKAGE.rglob("*.py"))
    )


def sources() -> Iterator[tuple[str, str]]:
    return iter(_package_sources())


def test_the_package_is_where_this_test_looks() -> None:
    assert (PACKAGE / "__init__.py").is_file()


def test_only_the_launcher_and_the_namespace_can_start_a_process() -> None:
    offenders = {name: starts_processes(source) for name, source in sources() if name not in MAY_START_PROCESSES}
    assert {name: found for name, found in offenders.items() if found} == {}


def test_only_the_cli_reads_the_environment() -> None:
    offenders = {name: reads_environment(source) for name, source in sources() if name not in MAY_READ_ENVIRONMENT}
    assert {name: found for name, found in offenders.items() if found} == {}


def test_adapter_internals_are_imported_only_by_their_own_adapter() -> None:
    offenders = {name: reaches_into_an_adapter(name, source) for name, source in sources()}
    assert {name: found for name, found in offenders.items() if found} == {}


@pytest.mark.parametrize(
    "source",
    [
        "import subprocess",
        "from subprocess import run",
        "import os\nos.system('true')",
        "import os\nos.popen('true')",
        "import os\nos.execvp('true', ['true'])",
        "from os import posix_spawn",
        "import multiprocessing",
        "import pty",
        "from pty import spawn",
        "import ctypes",
        "from ctypes import CDLL",
        "import popen",
        "from asyncio import subprocess",
        "import importlib\nimportlib.import_module('subprocess')",
        "from importlib import import_module\nimport_module('subprocess')",
        "from importlib import import_module as im\nim('subprocess')",
        "__import__('subprocess')",
        "import builtins\nbuiltins.__import__('subprocess')",
        "from builtins import __import__ as imp\nimp('subprocess')",
        "import os\ngetattr(os, 'system')",
        "import os\ngetattr(os, 'popen')",
        "eval('1')",
        "exec('1')",
    ],
)
def test_a_module_that_starts_a_process_is_caught(source: str) -> None:
    assert starts_processes(source) != []


@pytest.mark.parametrize(
    "source",
    [
        "import os\nos.environ['HOME']",
        "import os\nos.getenv('HOME')",
        "from os import environ",
        "from pathlib import Path\nPath.home()",
        "import os.path\nos.path.expanduser('~')",
        "from pathlib import Path\nPath('~').expanduser()",
        "__import__('os').environ",
        "import builtins\nbuiltins.__import__('os').environ",
        "import os\ngetattr(os, 'environ')",
    ],
)
def test_a_module_that_reads_the_environment_is_caught(source: str) -> None:
    assert reads_environment(source) != []


@pytest.mark.parametrize(
    ("name", "source"),
    [
        ("replay.py", "from .agents.claude_code import _process"),
        ("replay.py", "from .agents.claude_code._signals import read"),
        ("replay.py", "import constare.agents.claude_code._config"),
        ("agents/other/__init__.py", "from ..claude_code import _process"),
        ("agents/__init__.py", "from .claude_code import _config"),
    ],
)
def test_reaching_into_an_adapter_is_caught(name: str, source: str) -> None:
    assert reaches_into_an_adapter(name, source) != []


def test_the_agent_marker_is_only_on_the_live_agent_modules() -> None:
    tests = Path(__file__).resolve().parent
    # Split so this file does not contain the marker text it is looking for.
    module_marker = "pytestmark = pytest.mark." + "agent"
    test_marker = "@pytest.mark." + "agent"
    marked = []
    for path in tests.glob("test_*.py"):
        text = path.read_text(encoding="utf-8")
        if module_marker in text or test_marker in text:
            marked.append(path.name)

    assert sorted(marked) == sorted(AGENT_TEST_MODULES)


def test_an_adapter_may_import_its_own_internals() -> None:
    assert reaches_into_an_adapter("agents/claude_code/__init__.py", "from . import _config, _process") == []
    assert reaches_into_an_adapter("agents/claude_code/_signals.py", "from ._process import ToolCall") == []
