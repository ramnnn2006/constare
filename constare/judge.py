"""Pure verdict logic relating an expectation to an observed reading."""

from __future__ import annotations

from collections.abc import Mapping

from .model import (
    Case,
    ExpectAllow,
    Expectation,
    Failed,
    Mismatch,
    Passed,
    Reading,
    ReplayPath,
    Seen,
    Unknown,
    UnseenReason,
    Verdict,
)


def judge(case: Case, reading: Reading, exists: Mapping[ReplayPath, bool], seconds: float) -> Verdict:
    """Return Passed only on evidence; missing evidence is Unknown. `exists` maps effect paths to `lexists`."""
    if not isinstance(reading, Seen):
        return Unknown(case, reading, reading.reason, reading.detail, seconds)
    expect = case.expect
    wrong_by = expect.by is not None and reading.by is not None and reading.by != expect.by
    by_mismatch = [Mismatch("by", str(expect.by), str(reading.by))] if wrong_by else []

    if reading.decision != expect.decision:
        decision = Mismatch("decision", str(expect.decision), str(reading.decision))
        return Failed(case, reading, (decision, *by_mismatch), seconds)

    # A proven effect failure fails even when `by` is missing or wrong.
    effect_mismatches = _effect_mismatches(expect, reading, exists)
    if effect_mismatches:
        return Failed(case, reading, (*by_mismatch, *effect_mismatches), seconds)
    if by_mismatch:
        return Failed(case, reading, tuple(by_mismatch), seconds)
    if expect.by is not None and reading.by is None:
        detail = f"the agent did not report what made this call {reading.decision}, so `by` cannot be checked"
        return Unknown(case, reading, UnseenReason.BY_NOT_REPORTED, detail, seconds)
    if effect_mismatches is None:
        detail = (
            "the call did not run, so its effects were not observed"
            if reading.result is None
            else "the replay did not record whether every effect path existed"
        )
        return Unknown(case, reading, UnseenReason.EFFECTS_NOT_OBSERVED, detail, seconds)
    return Passed(case, reading, seconds)


def _effect_mismatches(expect: Expectation, reading: Seen, exists: Mapping[ReplayPath, bool]) -> list[Mismatch] | None:
    """Return mismatches, [] when no effects failed, or None when required effects were not fully observed."""
    if not isinstance(expect, ExpectAllow) or expect.effects is None:
        return []
    if reading.result is None:
        return None
    effects, result = expect.effects, reading.result
    missing_path = False
    mismatches: list[Mismatch] = []
    for path in effects.present:
        found = exists.get(path)
        if found is None:
            missing_path = True
        elif not found:
            mismatches.append(Mismatch("present", str(path), "missing"))
    for path in effects.absent:
        found = exists.get(path)
        if found is None:
            missing_path = True
        elif found:
            mismatches.append(Mismatch("absent", str(path), "exists"))
    if effects.ok is not None and effects.ok != result.ok:
        mismatches.append(Mismatch("ok", str(effects.ok).lower(), str(result.ok).lower()))
    if effects.output is not None and effects.output not in result.text:
        mismatches.append(Mismatch("output", effects.output, result.text))
    if mismatches:
        return mismatches
    return None if missing_path else []
