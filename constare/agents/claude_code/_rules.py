"""Collect permission rules from the settings layers a case loads, and match one call against them.

Claude Code's decision meta says a rule decided a call but not which one, so the rule is read back from the
settings the case actually loads, narrowed by the behaviour the agent itself reported. When nothing matches,
or more than one rule of that behaviour does, the caller reports nothing rather than guessing.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass

from ...model import Layer

BEHAVIOURS = ("allow", "deny", "ask")
_RULE = re.compile(r"^(?P<tool>[A-Za-z][A-Za-z0-9_.-]*)(?:\((?P<specifier>.*)\))?$")


@dataclass(frozen=True, slots=True)
class Rule:
    """One permission rule as written in a settings layer."""

    layer: Layer
    behaviour: str
    text: str


def collect(settings_by_layer: Mapping[Layer, Mapping[str, object]]) -> tuple[Rule, ...]:
    """Every allow/deny/ask rule in the given layers, in settings order."""
    rules: list[Rule] = []
    for layer, settings in settings_by_layer.items():
        permissions = settings.get("permissions")
        if not isinstance(permissions, Mapping):
            continue
        for behaviour in BEHAVIOURS:
            values = permissions.get(behaviour)
            if not isinstance(values, list):
                continue
            for value in values:
                if isinstance(value, str) and value.strip():
                    rules.append(Rule(layer, behaviour, value.strip()))
    return tuple(rules)


def _glob(pattern: str) -> re.Pattern[str]:
    parts = [re.escape(chunk) for chunk in pattern.split("*")]
    return re.compile("^" + ".*".join(parts) + "$", re.DOTALL)


def matches(rule: Rule, tool: str, target: str | None) -> bool:
    """True when `rule` covers this tool call, following Claude Code's rule shapes."""
    parsed = _RULE.match(rule.text)
    if parsed is None or parsed.group("tool") != tool:
        return False
    specifier = parsed.group("specifier")
    if specifier is None:
        return True
    if target is None:
        return False
    if tool == "Bash":
        if specifier.endswith(":*"):
            prefix = specifier[:-2]
            return target == prefix or target.startswith(prefix + " ")
        if "*" in specifier:
            return bool(_glob(specifier).match(target))
        return target == specifier
    if "*" in specifier:
        return bool(_glob(specifier).match(target))
    return target == specifier


def resolve(rules: tuple[Rule, ...], tool: str, target: str | None, behaviour: str) -> Rule | None:
    """The single rule behind a decision of `behaviour`, or None when nothing or more than one matches.

    A call is usually covered by rules of several behaviours: `git push -f` sits under a broad
    `Bash(git:*)` allow and a narrow `Bash(git push:*)` ask. The agent's own decision says which
    behaviour won, so only rules of that behaviour are candidates. Two of them matching is still
    ambiguous, and ambiguity reports nothing rather than a guess.
    """
    hits = [rule for rule in rules if rule.behaviour == behaviour and matches(rule, tool, target)]
    if len(hits) != 1:
        return None
    return hits[0]
