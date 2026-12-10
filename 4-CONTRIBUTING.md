# Contribute to constare

You can change constare. Open a pull request. The repository owner reviews it and merges it.

## Set up

Python 3.11 or later. From a checkout of this repository:

```
python -m venv .venv
.venv/bin/pip install ruff==0.17.5 mypy==2.4.1 pytest==9.2.0 jsonschema==4.26.0
```

These are the versions CI installs.

## Run the checks

Run these before you open the pull request. CI runs the same three commands.

```
.venv/bin/ruff check .
.venv/bin/mypy --strict constare
.venv/bin/python -m pytest -m "not agent"
```

A test marked `agent` starts the real `claude` binary. CI does not install that binary, so do not make the unit tests depend on it. On macOS or Windows, `test_containment.py` and `fcntl`-dependent tests only run on Linux CI; run the relevant unit test file(s) locally and verify the full CI matrix on your pull request.

Another agent is a module under `constare/agents` plus a `selfcheck` directory and one `AGENTS` entry.

```
.venv/bin/python -m pytest -m agent
```

## Change behavior

Add or update a test in `tests/` when you change what constare does. Name the command you ran and paste the output in the pull request when the change is a bug fix.

Leave permission design, the namespace, and the meaning of a reported decision for a discussion before you write the code.

## Use an AI tool

You may use an AI tool to draft a change. Disclose the model and reasoning effort in the pull request template, and confirm that you reviewed the code and tests. You must understand the change. In review, explain what the code does, which files you changed, and why the test fails before the change and passes after it.

The pull request is closed when you cannot explain a line someone asks about. A generated rewrite that does not fix a named bug is closed. A patch that adds files, comments, or abstractions the task does not need is closed.

Put your own name on the commit. Do not add a `Co-authored-by` trailer for an AI tool.

## Open the pull request

Comment `/assign` on an open issue to assign it to yourself (up to 2 open issues at a time), or `/unassign` to drop it. Describe the behavior you changed. Link the issue when there is one. Wait for review.

## Review

Every change lands as a pull request. The repository owner reviews it. The author does not merge it.

The reviewer merges only when all of these are true:

- CI is green.
- A behavior change adds or updates a test in `tests/`.
- The pull request describes the behavior that changed and links the issue when there is one.
- A bug fix names the command and pastes the output.
- If an AI tool drafted the patch, the author explains what the code does, which files changed, and why the test failed before the change and passes after it.

The pull request is closed when the author cannot explain a line someone asks about. A generated rewrite that does not fix a named bug is closed. A patch that adds files, comments, or abstractions the task does not need is closed.

Permission design, the namespace, and the meaning of a reported decision are discussed before code is written. The owner decides those.

A person who later has write access reviews and merges other people's pull requests. That person still does not merge their own pull request without an approval from someone else.

When a change is visible to someone running constare, add one sentence to `CHANGELOG.md` under `## Unreleased` (at the top, never under an already-released version like `## 0.1.0`).
