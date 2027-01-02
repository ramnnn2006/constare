# Changelog

## Unreleased

- Added the `gemini` real-binary adapter (`constare --agent gemini`) with loopback `streamGenerateContent` replay, `PATH` `bash` gate, policy/hook/mode self-checks, and `BeforeTool` hook support.
- Printed a one-line note on stderr when `--quiet` is used with `--format json`.
- Restricted `--jobs` to positive integers written with ASCII digits.
- Documented the default for `-j` / `--jobs` in `--help` output (CPU count, capped at 8).
- Clarified the `--project` `--help` description to note fallback to `cwd` when outside a git repository.
- Settings files and fixtures whose `permissions` or `hooks` have the wrong type are now rejected with a problem that names the file and key.

## 0.2.0 - 2026-12-27

- Removed the simulated `grok`, `codex`, and `antigravity` (`agy`) adapters and `constare.policy`; only `claude-code` ships now.
- Added `-q` / `--quiet` to omit passing rows and all-passing file sections from human output.
- Added `constare/report.schema.json` for JSON report schema 1.
- Rejected empty or whitespace-only `[replay].mode` values during case parsing.
- Unknown `--agent` names now suggest the closest match case-insensitively.
- Dropped the top-level `fcntl` import in the CLI; `workspace.Runs` rejects symlinked lock files and cleans up on lock failure.
- Tightened CLI, model, judge, containment, proxy, and MCP stand-in validation (flag parsing, non-UTF-8 stdout, sanitized stderr, non-empty `NO_COLOR`, immutable mappings, `lexists` checks, namespace checks, and proxy/MCP parsing limits).
- Trimmed sdist contents, added Python 3.11-3.14 classifiers, updated CI/release workflows, removed `issue-check.yml`, `issue-commands.yml`, `stale-assignments.yml`, and `pr-check.yml`, and cut down docs and templates.
- Added the `bwrap-containment` CI matrix job (`ubuntu-24.04` and `ubuntu-latest`) and Ubuntu 24.04 AppArmor profile instructions (from PR #32, with pinned action SHAs and `pip install -e ".[dev]"`).

- macOS runs can now contain execution with `sandbox-exec` instead of requiring `--uncontained`.

## 0.1.0

Checks Claude Code permission rules, hooks, modes, and sandbox settings from case files. Replays each call into the real `claude` binary against a scripted model. Needs no API key. The same case files can target grok, codex, and antigravity (agy). `--no-cache` ignores a cached self-check result.

An empty `output` check is refused. A missing or wrong `by` no longer hides effect failures. An effects probe does not run when the namespace is off, and `by = "sandbox"` is not judged unless the probes that cover it can run. An unreadable `include` is reported as a case problem. A crash while printing the report exits 3. Setting `CONSTARE_CONTAINED` in the environment does not mark a run contained. An interrupt exits 3. The sandbox outside-write probe quotes its path. A run directory under `/tmp/claude` is refused. Managed settings are included when deciding whether a sandboxed command runs without asking. An include that is not a regular file, and a fixture that collides with a directory, stop the run with a case problem. Newlines in the human report stay on their row. A symlink that would mount the home or a parent directory is not used as a namespace bind. Extra file descriptors are closed before the namespace starts. Config symlinks are copied as symlinks, and a removed MCP tool is not a deny when the gate held another command.
