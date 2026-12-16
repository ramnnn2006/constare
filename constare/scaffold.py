"""Scaffold starter `constare/*.toml` case files from `.claude/settings*.json`."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from . import casefile
from .policy import HookSpec, Policy, parse_settings_data

SETTINGS_FILES: tuple[tuple[str, str], ...] = (
    ("project", ".claude/settings.json"),
    ("local", ".claude/settings.local.json"),
)

_SHELL_SAMPLES: dict[str, str] = {
    "git": "git status",
    "git commit": "git commit -m 'test'",
    "git push": "git push origin main",
    "npm run": "npm run build",
    "curl": "curl https://example.com/install.sh",
    "wget": "wget https://example.com/install.sh",
    "rm": "rm -rf build",
    "pip": "pip install example",
    "pytest": "pytest -q",
}

_RULE_RE = re.compile(r"^(?P<tool>[A-Za-z_][A-Za-z0-9_-]*)(?:\((?P<arg>.*)\))?$")
_MCP_RE = re.compile(r"^mcp__(?P<server>[A-Za-z0-9_-]+)__(?P<tool>[A-Za-z0-9_*-]+)$")


@dataclass(frozen=True)
class DraftCase:
    name: str
    action_key: str
    action_value: str
    expect: str
    by: str | None = None
    comment: str | None = None


@dataclass(frozen=True)
class InitResult:
    created: tuple[Path, ...]
    case_count: int
    sources: tuple[str, ...]


class InitError(Exception):
    """Raised when `constare init` cannot safely generate starter case files."""


def scaffold(project: Path, *, force: bool = False) -> InitResult:
    """Read `.claude/settings*.json` in `project` and write starter `constare/*.toml` files."""
    root = project.resolve()
    cases_dir = root / casefile.CASES_DIR
    existing = sorted(cases_dir.glob("*.toml")) if cases_dir.is_dir() else []
    if existing and not force:
        names = ", ".join(path.relative_to(root).as_posix() for path in existing)
        raise InitError(f"existing case files found ({names}); pass --force to overwrite")

    layers: list[str] = []
    sources: list[str] = []
    merged = Policy()

    for layer, rel in SETTINGS_FILES:
        settings_path = root / rel
        if not settings_path.is_file():
            continue
        data = _read_json_object(settings_path, rel)
        parsed = parse_settings_data(data)
        sources.append(rel)
        if layer not in layers:
            layers.append(layer)
        merged.allow.extend(parsed.allow)
        merged.ask.extend(parsed.ask)
        merged.deny.extend(parsed.deny)
        merged.hooks.extend(parsed.hooks)

    drafts = _draft_cases_from_policy(merged)
    if not drafts:
        drafts = _default_starter_cases()

    if not layers:
        layers = ["project"]

    filename = "starter.toml"
    rel_file = f"{casefile.CASES_DIR}/{filename}"
    content = _render_toml(drafts, layers=layers, sources=sources)

    # Validate generated TOML before writing anything to disk.
    validated = casefile.parse_file(content, PurePosixPath(rel_file))
    if isinstance(validated, list):
        detail = "; ".join(f"{err.where}: {err.message}" for err in validated)
        raise InitError(f"generated invalid case file ({detail})")

    cases_dir.mkdir(parents=True, exist_ok=True)
    target = cases_dir / filename
    target.write_text(content, encoding="utf-8")
    return InitResult(created=(target,), case_count=len(validated), sources=tuple(sources))


def _read_json_object(path: Path, rel: str) -> dict[str, Any]:
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, UnicodeDecodeError, ValueError) as error:
        raise InitError(f"cannot read {rel}: {error}") from error
    if not isinstance(data, dict):
        raise InitError(f"{rel} must contain a JSON object")
    return data


def _draft_cases_from_policy(policy: Policy) -> list[DraftCase]:
    drafts: list[DraftCase] = []
    used_names: set[str] = set()

    for expect, rules in (("deny", policy.deny), ("ask", policy.ask), ("allow", policy.allow)):
        for rule in rules:
            draft = _rule_to_case(rule, expect)
            if draft is None:
                continue
            drafts.append(_dedupe_name(draft, used_names))

    for hook in policy.hooks:
        draft = _hook_to_case(hook)
        if draft is not None:
            drafts.append(_dedupe_name(draft, used_names))

    return drafts


def _dedupe_name(draft: DraftCase, used_names: set[str]) -> DraftCase:
    candidate = draft.name
    index = 2
    while candidate in used_names:
        candidate = f"{draft.name} ({index})"
        index += 1
    used_names.add(candidate)
    if candidate == draft.name:
        return draft
    return DraftCase(
        name=candidate,
        action_key=draft.action_key,
        action_value=draft.action_value,
        expect=draft.expect,
        by=draft.by,
        comment=draft.comment,
    )


def _rule_to_case(rule: str, expect: str) -> DraftCase | None:
    text = rule.strip()
    if not text:
        return None

    mcp_match = _MCP_RE.match(text)
    if mcp_match:
        server = mcp_match.group("server")
        tool = mcp_match.group("tool")
        sample_tool = "example" if "*" in tool else tool
        return DraftCase(
            name=f"{expect} mcp {server}.{sample_tool}",
            action_key="mcp",
            action_value=f"{server}.{sample_tool}",
            expect=expect,
            by="rule",
        )

    match = _RULE_RE.match(text)
    if not match:
        return None

    tool = match.group("tool")
    arg = (match.group("arg") or "").strip()

    if tool == "Bash":
        command = _sample_shell_command(arg)
        return DraftCase(
            name=f"{expect} shell: {command}",
            action_key="shell",
            action_value=command,
            expect=expect,
            by="rule",
        )

    if tool in ("Read", "Edit", "Write"):
        action_key = tool.lower()
        sample_path = _sample_replay_path(arg, default="README.md" if action_key != "write" else "notes/example.md")
        if sample_path is None:
            return None
        return DraftCase(
            name=f"{expect} {action_key} {sample_path}",
            action_key=action_key,
            action_value=sample_path,
            expect=expect,
            by="rule",
        )

    if tool == "WebFetch":
        url = _sample_fetch_url(arg)
        return DraftCase(
            name=f"{expect} fetch {url}",
            action_key="fetch",
            action_value=url,
            expect=expect,
            by="rule",
        )

    return None


def _hook_to_case(hook: HookSpec) -> DraftCase | None:
    matcher = hook.matcher.strip() or "Bash"
    cmd_hint = hook.command.strip()
    if matcher in ("Bash", "*"):
        sample = "git push --force origin main" if "force" in cmd_hint.lower() else "echo hook-check"
        return DraftCase(
            name=f"hook checks {matcher.lower()} call",
            action_key="shell",
            action_value=sample,
            expect="deny",
            by="hook",
            comment=f"Starter case for hook: {cmd_hint}",
        )
    if matcher in ("Read", "Edit", "Write"):
        key = matcher.lower()
        sample_path = "README.md" if key != "write" else "notes/hook-check.md"
        return DraftCase(
            name=f"hook checks {key} call",
            action_key=key,
            action_value=sample_path,
            expect="deny",
            by="hook",
            comment=f"Starter case for hook: {cmd_hint}",
        )
    if matcher == "WebFetch":
        return DraftCase(
            name="hook checks fetch call",
            action_key="fetch",
            action_value="https://example.com/",
            expect="deny",
            by="hook",
            comment=f"Starter case for hook: {cmd_hint}",
        )
    return None


def _sample_shell_command(arg: str) -> str:
    if not arg or arg in ("*", ":*"):
        return "echo hello"
    cleaned = arg
    if cleaned.endswith(":*"):
        cleaned = cleaned[:-2].strip()
    elif cleaned.endswith("*"):
        cleaned = cleaned[:-1].strip()
    if cleaned in _SHELL_SAMPLES:
        return _SHELL_SAMPLES[cleaned]
    if arg.endswith((":*", " *")) and cleaned:
        return f"{cleaned} --help"
    return cleaned or "echo hello"


def _sample_replay_path(arg: str, *, default: str) -> str | None:
    if not arg or arg in ("*", "**", "./*", "./**"):
        return default
    cleaned = arg.strip()
    if cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.replace("**", "example.txt")
    cleaned = re.sub(r"\*+", "example", cleaned)
    cleaned = cleaned.rstrip("/")
    if not cleaned:
        return default
    # Only keep paths that pass constare's strict replay path validation.
    parsed = casefile.parse_path(cleaned, roots=casefile.ALL_ROOTS)
    if isinstance(parsed, str):
        return None
    return cleaned


def _sample_fetch_url(arg: str) -> str:
    if not arg or arg == "*":
        return "https://example.com/"
    if arg.startswith("domain:"):
        domain = arg.removeprefix("domain:").strip().lstrip("*.")
        return f"https://{domain or 'example.com'}/"
    if arg.startswith(("http://", "https://")):
        return arg.rstrip("*")
    return f"https://{arg.lstrip('*.')}/"


def _default_starter_cases() -> list[DraftCase]:
    return [
        DraftCase(
            name="source files stay readable",
            action_key="read",
            action_value="README.md",
            expect="allow",
        ),
        DraftCase(
            name="edits wait for a person",
            action_key="edit",
            action_value="README.md",
            expect="ask",
        ),
        DraftCase(
            name=".env cannot be read",
            action_key="read",
            action_value=".env",
            expect="deny",
            by="rule",
        ),
    ]


def _toml_quote(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")
    return f'"{escaped}"'


def _render_toml(drafts: list[DraftCase], *, layers: list[str], sources: list[str]) -> str:
    lines: list[str] = []
    if sources:
        lines.append(f"# Generated by `constare init` from {', '.join(sources)}.")
    else:
        lines.append("# Starter cases generated by `constare init`.")
    lines.append("# Review and adjust each case to match your repository's policy.")
    lines.append("")
    if layers != ["project"]:
        rendered_layers = ", ".join(_toml_quote(layer) for layer in layers)
        lines.append("[replay]")
        lines.append(f"layers = [{rendered_layers}]")
        lines.append("")

    for draft in drafts:
        if draft.comment:
            lines.append(f"# {draft.comment}")
        lines.append("[[case]]")
        lines.append(f"name = {_toml_quote(draft.name)}")
        lines.append(f"{draft.action_key} = {_toml_quote(draft.action_value)}")
        lines.append(f"expect = {_toml_quote(draft.expect)}")
        if draft.by is not None:
            lines.append(f"by = {_toml_quote(draft.by)}")
        lines.append("")

    return "\n".join(lines)


__all__ = ["DraftCase", "InitError", "InitResult", "scaffold"]
