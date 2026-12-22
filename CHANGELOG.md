# Changelog

## Unreleased

<!-- Add user-visible changes here (one concise sentence), never under an already-released version below. -->

Empty or whitespace-only `[replay].mode` values are rejected while parsing case files.

`constare --format json` ships a JSON Schema for schema 1 at `constare/report.schema.json`, and a test validates every document against it.

`-q` / `--quiet` omits passing rows and all-passing file sections from human output.

An unknown `--agent` name suggests the closest known agent when there is a close match, regardless of letter case.

Importing the CLI no longer requires the POSIX-only `fcntl` module.

## 0.1.0

Checks Claude Code permission rules, hooks, modes, and sandbox settings from case files. Replays each call into the real `claude` binary against a scripted model. Needs no API key. The same case files can target grok, codex, and antigravity (agy). `--no-cache` ignores a cached self-check result.

An empty `output` check is refused. A missing or wrong `by` no longer hides effect failures. An effects probe does not run when the namespace is off, and `by = "sandbox"` is not judged unless the probes that cover it can run. An unreadable `include` is reported as a case problem. A crash while printing the report exits 3. Setting `CONSTARE_CONTAINED` in the environment does not mark a run contained. An interrupt exits 3. The sandbox outside-write probe quotes its path. A run directory under `/tmp/claude` is refused. Managed settings are included when deciding whether a sandboxed command runs without asking. An include that is not a regular file, and a fixture that collides with a directory, stop the run with a case problem. Newlines in the human report stay on their row. A symlink that would mount the home or a parent directory is not used as a namespace bind. Extra file descriptors are closed before the namespace starts. Config symlinks are copied as symlinks, and a removed MCP tool is not a deny when the gate held another command.
