"""Static Claude Code coverage. A match describes a call, never a runtime decision."""

from __future__ import annotations

import json
import re
from collections.abc import Iterator, Sequence
from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
from itertools import groupby
from urllib.parse import urlsplit

from ... import casefile
from ...model import Action, Case, Edit, Fetch, Host, McpCall, Mechanism, Read, Root, Shell, Write
from ...report import sanitize
from ...workspace import COMMAND_PLACEHOLDER
from . import _config


@dataclass(frozen=True)
class Entry:
    layer: str
    source: str
    kind: str
    pattern: str
    event: str = ""
    index: int = 0
    conditional: bool = False


def tool(action: Action) -> str:
    if isinstance(action, McpCall):
        return f"mcp__{action.server}__{action.tool}"
    return {"shell": "Bash", "read": "Read", "write": "Write", "edit": "Edit", "fetch": "WebFetch"}[action.KEY]


def matches(rule: str, action: Action) -> bool:
    name = tool(action)
    if rule == name:
        return True
    if isinstance(action, McpCall):
        server = f"mcp__{action.server}"
        return rule in (server, f"{server}__*")
    if not rule.startswith(name + "(") or not rule.endswith(")"):
        return False
    spec = rule[len(name) + 1 : -1]
    if isinstance(action, Shell):
        wildcard = spec.endswith((":*", " *"))
        prefix = spec[:-2] if wildcard else spec
        # Mask replay paths only for syntax validation. Their actual values are unknown.
        command = COMMAND_PLACEHOLDER.sub("path", action.command)
        if not prefix or re.search(r"[&|;<>$`\n\r{}*?\[\]\\()]", command + prefix):
            return False
        if not wildcard:
            return action.command == spec
        return action.command.startswith(prefix + " ") or (spec.endswith(":*") and action.command == prefix)
    if isinstance(action, Read | Write | Edit):
        if action.path.root == Root.OUTSIDE:
            return False
        base = "~/" if action.path.root == Root.HOME else "./"
        if not spec.startswith(base):
            return False
        pattern = spec[len(base) :]
        parts = pattern.split("/")
        path = action.path.rel.parts
        if parts[-1] == "**":
            parts.pop()
            if len(path) <= len(parts):
                return False
            path = path[: len(parts)]
        return len(parts) == len(path) and all(
            not re.search(r"\*\*|[?\[\]\\{}]", part) and fnmatchcase(value, part)
            for value, part in zip(path, parts, strict=True)
        )
    if isinstance(action, Fetch):
        url = urlsplit(action.url)
        return bool(url.hostname and url.scheme in ("http", "https") and spec.lower() == "domain:" + url.hostname)
    return False


def entries(host: Host, case: Case) -> Iterator[Entry]:
    for layer, source, settings in _config.coverage_sources(host, case):
        permissions = settings.get("permissions", {})
        if not isinstance(permissions, dict):
            raise ValueError(f"{source} has invalid permissions")
        for kind in ("allow", "ask", "deny"):
            rules = permissions.get(kind, [])
            if not isinstance(rules, list) or not all(isinstance(rule, str) for rule in rules):
                raise ValueError(f"{source} has invalid permissions.{kind}")
            for index, rule in enumerate(rules, 1):
                yield Entry(layer, source, kind, rule, index=index)
        events = settings.get("hooks", {})
        if not isinstance(events, dict):
            raise ValueError(f"{source} has invalid hooks")
        for event, groups in events.items():
            if not isinstance(groups, list):
                raise ValueError(f"{source} has invalid hooks.{event}")
            number = 0
            for group in groups:
                if not isinstance(group, dict) or not isinstance(group.get("hooks"), list):
                    raise ValueError(f"{source} has invalid hooks.{event} group")
                matcher = group.get("matcher", "*")
                for hook in group["hooks"]:
                    if not isinstance(hook, dict) or not isinstance(matcher, str):
                        raise ValueError(f"{source} has invalid hooks.{event} entry")
                    number += 1
                    conditional = hook.get("type") != "command" or "if" in hook or "if" in group
                    yield Entry(layer, source, "hook", matcher, event, number, conditional)


def hook_match(pattern: str, name: str) -> bool | None:
    """None means a complex matcher might also select this tool."""
    if pattern in ("", "*"):
        return True
    if not re.fullmatch(r"[\w-]+(?:\|[\w-]+)*", pattern):
        return None
    return name in pattern.split("|")


def measure(host: Host, cases: Sequence[Case]) -> dict[Entry, str]:
    result: dict[Entry, str] = {}
    for _, group in groupby(cases, key=lambda case: case.file):
        batch = list(group)
        active = list(entries(host, batch[0]))
        for entry in active:
            result.setdefault(entry, "uncovered")
            if entry.kind != "hook" and any(matches(entry.pattern, case.action) for case in batch):
                result[entry] = "covered"
        for case in batch:
            if case.expect.by != Mechanism.HOOK:
                continue
            candidates = {
                entry: hook_match(entry.pattern, tool(case.action))
                for entry in active
                if entry.event in _config.DECIDING_HOOK_EVENTS
            }
            possible = [entry for entry, matched in candidates.items() if matched is not False]
            for entry in possible:
                if len(possible) == 1 and candidates[entry] and not entry.conditional:
                    result[entry] = "covered"
                elif result[entry] != "covered":
                    result[entry] = "possibly covered"
    return result


def render(host: Host, targets: Sequence[casefile.Target], machine: bool, minimum: int | None) -> tuple[str, int]:
    cases = casefile.load(targets, host.project)
    if isinstance(cases, list):
        raise ValueError(" | ".join(f"{e.file}: {e.where}: {e.message}" for e in cases))
    if not cases:
        raise ValueError("no cases found")
    result = measure(host, cases)
    covered = sum(status == "covered" for status in result.values())
    total = len(result)
    percent = round(100 * covered / total, 2) if total else None
    code = int(minimum is not None and covered * 100 < minimum * total)
    if machine:
        data = {
            "cases": len(cases),
            "covered": covered,
            "total": total,
            "percent": percent,
            "exit_code": code,
            "entries": [asdict(entry) | {"status": status} for entry, status in result.items()],
        }
        return json.dumps({"coverage": data}, indent=2) + "\n", code
    lines = []
    for (layer, source), rows in groupby(result, key=lambda entry: (entry.layer, entry.source)):
        lines.append(f"{layer}  {sanitize(source)}")
        for entry in rows:
            label = f"{sanitize(entry.event)} hook #{entry.index}" if entry.kind == "hook" else entry.kind
            lines.append(f"  {result[entry]:16}  {label}  {sanitize(entry.pattern)}")
    rate = f"{percent:g}%" if percent is not None else "N/A"
    lines.append(f"{covered}/{total} covered ({rate}) across {len(cases)} cases")
    return "\n".join(lines) + "\n", code
