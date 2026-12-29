# Contributing

Open a PR. Discuss permission design, namespace isolation, or decision semantics in an issue before writing code.

For quick questions or help getting set up, join the [constare Discord](https://discord.gg/K8aGUBDF6Z).

## Setup

Use Python 3.11 or newer. Most unit tests also run on macOS and Windows. Importing constare does not require `fcntl`; workspace locking loads it on demand. The `bwrap` containment tests require Linux, and the native `sandbox-exec` tests require macOS.

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

Pinned dev tools are in `pyproject.toml` under `[project.optional-dependencies].dev`.

## Checks

CI (`.github/workflows/ci.yml`) runs these on Linux (lint/typecheck/build on Python 3.12, unit tests on 3.11-3.14), plus `python -m build` and wheel/sdist resource checks:

```
.venv/bin/ruff check .
.venv/bin/mypy --strict constare
.venv/bin/python -m pytest -m "not agent"
```

Tests marked `agent` launch the real `claude` binary, which CI does not install. Run them locally with:

```
.venv/bin/python -m pytest -m agent
```

To add an agent, put a subpackage under `constare/agents/` with `selfcheck/*.toml` files and add it to `AGENTS`. CI discovers `selfcheck/` in the wheel automatically.

## PR expectations

- Add or update tests in `tests/` for behavior changes. For bug fixes, paste the repro command and output from before the fix (strip home paths and secrets).
- Add one short line under `## Unreleased` in `CHANGELOG.md` for user-visible changes. Never edit released sections like `## 0.1.0`.
- You own the diff. If an AI tool drafted part of it, say so briefly and make sure you can explain every line. Unexplained rewrites and speculative abstractions will be closed.
- Every change lands via PR and needs review before merging.
