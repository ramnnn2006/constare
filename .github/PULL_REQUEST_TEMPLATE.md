## What changed

<!-- One or two lines on the behavior change. Link the issue if there is one. -->

## Tests

<!-- Test added/updated in tests/, or why none is needed. For bug fixes, include the repro command and output (strip home paths, secrets, and agent binary paths). -->

## Checklist

- [ ] `ruff check .`
- [ ] `mypy --strict constare`
- [ ] `python -m pytest -m "not agent"`
- [ ] Added a line under `## Unreleased` in `CHANGELOG.md` if user-visible
