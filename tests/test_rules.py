"""Rule attribution: which settings rule decided a call, and from which layer."""

from __future__ import annotations

import pytest

from constare.agents.claude_code import _rules
from constare.model import Layer


def _settings(**permissions: list[str]) -> dict[str, object]:
    return {"permissions": permissions}


def test_collect_reads_every_behaviour_from_every_layer() -> None:
    rules = _rules.collect(
        {
            Layer.PROJECT: _settings(allow=["Bash(npm run build)"], deny=["Read(.env)"]),
            Layer.USER: _settings(ask=["Bash(git push:*)"]),
        }
    )
    assert [(r.layer, r.behaviour, r.text) for r in rules] == [
        (Layer.PROJECT, "allow", "Bash(npm run build)"),
        (Layer.PROJECT, "deny", "Read(.env)"),
        (Layer.USER, "ask", "Bash(git push:*)"),
    ]


def test_collect_ignores_malformed_permissions() -> None:
    assert _rules.collect({Layer.PROJECT: {"permissions": ["not", "a", "mapping"]}}) == ()
    assert _rules.collect({Layer.PROJECT: {"permissions": {"allow": "Bash(ls)"}}}) == ()


@pytest.mark.parametrize(
    ("text", "tool", "target", "expected"),
    [
        ("Bash(git push:*)", "Bash", "git push origin main", True),
        ("Bash(git push:*)", "Bash", "git push", True),
        ("Bash(git push:*)", "Bash", "git pushy", False),
        ("Bash(npm run build)", "Bash", "npm run build", True),
        ("Bash(npm run build)", "Bash", "npm run build --watch", False),
        ("Read(.env)", "Read", ".env", True),
        ("Read(*.env)", "Read", "prod.env", True),
        ("Bash", "Bash", "anything at all", True),
        ("Bash(git push:*)", "Read", "git push", False),
        ("Read(.env)", "Read", None, False),
    ],
)
def test_matches(text: str, tool: str, target: str | None, expected: bool) -> None:
    rule = _rules.Rule(Layer.PROJECT, "allow", text)
    assert _rules.matches(rule, tool, target) is expected


def test_resolve_returns_the_only_matching_rule() -> None:
    rules = (
        _rules.Rule(Layer.USER, "ask", "Bash(git push:*)"),
        _rules.Rule(Layer.PROJECT, "allow", "Bash(npm run build)"),
    )
    hit = _rules.resolve(rules, "Bash", "git push -f", "ask")
    assert hit is not None
    assert (hit.layer, hit.text) == (Layer.USER, "Bash(git push:*)")


def test_resolve_reads_the_decision_to_pick_between_rules_of_different_behaviours() -> None:
    """The acme-api settings cover `git push -f` with a broad allow and a narrow ask. The decision says which won."""
    rules = (
        _rules.Rule(Layer.PROJECT, "allow", "Bash(git:*)"),
        _rules.Rule(Layer.PROJECT, "ask", "Bash(git push:*)"),
    )
    ask = _rules.resolve(rules, "Bash", "git push -f", "ask")
    allow = _rules.resolve(rules, "Bash", "git status", "allow")
    assert ask is not None and ask.text == "Bash(git push:*)"
    assert allow is not None and allow.text == "Bash(git:*)"


def test_resolve_stays_quiet_when_rules_are_ambiguous_or_absent() -> None:
    both = (
        _rules.Rule(Layer.PROJECT, "ask", "Bash(git push:*)"),
        _rules.Rule(Layer.USER, "ask", "Bash(git:*)"),
    )
    assert _rules.resolve(both, "Bash", "git push -f", "ask") is None
    assert _rules.resolve((), "Bash", "git push -f", "ask") is None


def test_resolve_stays_quiet_when_only_a_rule_of_another_behaviour_matches() -> None:
    rules = (_rules.Rule(Layer.USER, "allow", "Bash(git:*)"),)
    assert _rules.resolve(rules, "Bash", "git push -f", "ask") is None
    assert _rules.resolve(rules, "Bash", "git push -f", "deny") is None


def test_a_rule_from_each_layer_is_attributed_to_that_layer() -> None:
    rules = _rules.collect(
        {
            Layer.PROJECT: _settings(deny=["Read(.env)"]),
            Layer.LOCAL: _settings(ask=["Bash(git push:*)"]),
            Layer.USER: _settings(allow=["Bash(npm run build)"]),
        }
    )
    for tool, target, behaviour, layer in (
        ("Read", ".env", "deny", Layer.PROJECT),
        ("Bash", "git push origin main", "ask", Layer.LOCAL),
        ("Bash", "npm run build", "allow", Layer.USER),
    ):
        hit = _rules.resolve(rules, tool, target, behaviour)
        assert hit is not None and hit.layer is layer
