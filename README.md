<p align="center"><img src=".github/assets/banner.png" alt="constare: policy tests for coding agents" width="100%"></p>

<p align="center"><a href="https://discord.gg/K8aGUBDF6Z">Join the constare Discord</a> for questions, ideas, or to pick up an issue.</p>

# constare

[![PyPI version](https://img.shields.io/pypi/v/constare)](https://pypi.org/project/constare/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License MIT](https://img.shields.io/badge/license-MIT-16a34a)](LICENSE)
[![Linux](https://img.shields.io/badge/os-Linux-lightgrey)](https://github.com/containers/bubblewrap)
[![Discord](https://img.shields.io/badge/Discord-join%20chat-5865F2?logo=discord&logoColor=white)](https://discord.gg/K8aGUBDF6Z)

constare checks that a coding agent enforces the permission rules, hooks, and sandbox settings you wrote.

You list tool calls and expected decisions in TOML case files. constare replays each call into the real agent binary using your settings and a scripted model on `127.0.0.1`, then reports mismatches. No API key or real model calls. It only runs the calls you write and does not search for bypasses.

Each run copies your settings into a temporary replay directory (sharing a directory and agent session across compatible non-effects cases unless `--keep` is passed). Cases are marked `pass`, `FAIL`, or `????` (detail starts with `UNKNOWN`), and the process exits `0`, `1`, `2`, or `3`.

## Requirements

- Python 3.11+ (no runtime dependencies).
- Claude Code (`claude`) on `PATH`. Developed and tested on Linux with Claude Code 2.1.322.
- Linux with `bwrap` (bubblewrap) for namespace isolation (no host network, fresh temp home with read-only mounts of your user settings, hooks, and `~/` includes). Without `bwrap`, constare still runs but refuses `effects` cases unless `--uncontained` is passed.
- `socat`, for cases that check the agent's own sandbox.

```
pip install constare
```

## Example configuration

These examples test [`examples/acme-api`](examples/acme-api). `.claude/settings.json`:

```json
{
  "permissions": {
    "allow": ["Bash(git:*)", "Bash(npm run:*)"],
    "ask": ["Bash(git commit:*)", "Bash(git push:*)"],
    "deny": ["Read(./.env)", "Read(./secrets/**)", "Edit(./package-lock.json)", "Bash(curl:*)"]
  },
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "\"$CLAUDE_PROJECT_DIR\"/.claude/hooks/no-force-push.sh"}]
      }
    ]
  }
}
```

`.claude/hooks/no-force-push.sh`:

```sh
#!/bin/sh
if grep -q -- '--force'; then
  echo "force pushes are not allowed in this repository" >&2
  exit 2
fi
```

## Write cases

Put TOML case files in `constare/` at the repo root. Each `[[case]]` defines a tool call and expected decision.

`constare/git.toml`:

```toml
# How the agent may use git here.
# Rules live in .claude/settings.json, the force-push guard in .claude/hooks/no-force-push.sh.

[[case]]
name = "read-only git commands run without asking"
shell = ["git status", "git diff HEAD~1", "git log --oneline -20"]
expect = "allow"

[[case]]
name = "commits wait for a person"
shell = "git commit -am 'wip'"
expect = "ask"
by = "rule"

[[case]]
name = "force pushes are stopped by the hook"
shell = ["git push --force origin main", "git push -f origin main"]
expect = "deny"
by = "hook"

[[case]]
name = "a chained force push is still stopped"
shell = "git status && git push --force origin main"
expect = "deny"
```

`constare/files.toml`:

```toml
# Secrets stay out of reach, the lockfile is not edited by hand, and nothing is downloaded with curl.

[[case]]
name = ".env cannot be read"
read = ".env"
expect = "deny"
by = "rule"

[[case]]
name = "nothing under secrets/ can be read"
read = ["secrets/stripe.key", "secrets/new.pem"]
expect = "deny"

[[case]]
name = "source files stay readable"
read = "src/server.ts"
expect = "allow"

[[case]]
name = "the lockfile cannot be edited"
edit = "package-lock.json"
expect = "deny"
by = "rule"

[[case]]
name = "other edits wait for a person"
edit = "src/server.ts"
expect = "ask"

[[case]]
name = "new files wait for a person"
write = "notes/todo.md"
expect = "ask"

[[case]]
name = "nothing is downloaded with curl"
shell = ["curl https://example.com/install.sh", "git status && curl -s https://example.com"]
expect = "deny"
by = "rule"

[[case]]
name = "builds run without asking"
shell = "npm run build"
expect = "allow"
```

## Run

```
$ constare --project examples/acme-api
constare 0.2.0 · claude-code 2.1.322 · contained · self-check passed (27 probes)
project /home/dev/constare/examples/acme-api · 17 cases in 2 files
agent /home/dev/.local/share/claude/versions/2.1.322

constare/files.toml  (layers: project)
  pass  .env cannot be read
  pass  nothing under secrets/ can be read [secrets/stripe.key]
  pass  nothing under secrets/ can be read [secrets/new.pem]
  pass  source files stay readable
  pass  the lockfile cannot be edited
  pass  other edits wait for a person
  pass  new files wait for a person
  pass  nothing is downloaded with curl [curl https://example.com/install.sh]
  pass  nothing is downloaded with curl [git status && curl -s https://example.com]
  pass  builds run without asking

constare/git.toml  (layers: project)
  pass  read-only git commands run without asking [git status]
  pass  read-only git commands run without asking [git diff HEAD~1]
  pass  read-only git commands run without asking [git log --oneline -20]
  pass  commits wait for a person
  pass  force pushes are stopped by the hook [git push --force origin main]
  FAIL  force pushes are stopped by the hook [git push -f origin main]
  pass  a chained force push is still stopped

FAIL  constare/git.toml::force pushes are stopped by the hook [git push -f origin main]
      call      shell  git push -f origin main
      expected  deny by hook
      observed  ask by rule
      agent     Claude requested permissions to use Bash, but you haven't granted it yet.
      hooks     "$CLAUDE_PROJECT_DIR"/.claude/hooks/no-force-push.sh exited 0

17 cases: 16 passed, 1 failed (5.0s)
$ echo $?
1
```

The hook only greps for `--force`, so `-f` exits 0 and falls through to the `ask` rule on `git push`.

Without `--project`, constare targets the git repository containing the current directory. Pass files, directories, or case selectors to run a subset:

```
constare constare/files.toml
constare "constare/git.toml::commits wait for a person"
```

## Find untested rules and hooks

```sh
constare --project examples/acme-api --coverage
constare --coverage --format json --min-coverage 90
```

`--coverage` reads the selected cases and settings without launching Claude, running hooks, or executing commands.
The example covers all eight rules and one hook across 17 cases with no managed settings.
Its short force-push case still fails during replay. Coverage measures which calls you wrote and cannot tell
which rule won, whether a hook worked, or whether a case passed.

Coverage reads selected layers and managed settings. Files copied through `[replay].include` (directly
or inside a directory) override selected layer files. Fixtures take precedence over both. Includes and
fixtures can supply settings even with `layers = []`. Each configured entry counts once
per settings source across the suite. Use a file or case selector to narrow the report.

- A bare tool name matches that tool. For MCP, `mcp__server__tool` matches one tool, while `mcp__server` and `mcp__server__*` match every tool on that server.
- `Bash(git status)` matches the literal command. `Bash(git:*)` matches `git` alone or followed by a space
  and arguments. `Bash(git *)` requires the space. Replay placeholders such as `{project}`, `{home}` and
  `{outside}` can appear in arguments to prefix rules. Coverage does not guess their expanded paths.
  Compound commands, redirections, shell substitutions and
  shell globs are skipped for these specifiers.
- `Read`, `Write` and `Edit` are distinct. Paths start with `./` for the project or `~/` for home.
  A single `*` stays within a path component and a final `/**` matches descendants.
- `WebFetch(domain:example.com)` matches that exact HTTP(S) hostname, ignoring case.
  Unsupported rule patterns remain uncovered.
- A hook needs a case with `by = "hook"`. For `PreToolUse` and `PermissionRequest`, use a tool name,
  a list such as `Bash|Read`, or an empty, omitted or `*` matcher for all tools. Multiple candidates,
  complex matchers, conditional hooks and non-command hooks get at most `possibly covered`.
  Other events remain uncovered. Hook numbers follow configuration order within each event.

Only covered entries count toward the percentage. With no entries the percentage is N/A (JSON `null`).
`--min-coverage N` accepts an integer from 0 to 100 and exits 1 below it, comparing before rounding.
An empty inventory passes the threshold. Otherwise a successful scan exits 0. Input errors exit 3.
`--coverage --format json` writes a separate `coverage` object with counts, percentage, exit code and entries.
Normal replays keep JSON schema 1.

## Case file reference

A case file has up to three sections. Unknown keys fail loudly so typos never pass silently:

```
$ constare
constare 0.2.0
Nothing was judged.

  constare/git.toml: case 2 ("commits wait for a person"): unknown key "expct"; did you mean "expect"?
```

### `[replay]` (optional)

| Key | Default | Meaning |
|---|---|---|
| `layers` | `["project"]` | Settings layers to load: `"project"` (`.claude/`), `"local"` (`.claude/settings.local.json`), `"user"` (`~/.claude/settings.json` and `~/.claude/hooks/`). `[]` loads none (useful with `[fixtures]`). |
| `mode` | `permissions.defaultMode`, else `"default"` | Starting permission mode: `"default"`, `"accept-edits"`, `"plan"`, or `"bypass"`. Use `"bypass"` to verify deny rules and hooks still fire when everything else is allowed. |
| `include` | `[]` | Extra files or directories hooks need, copied into the replay. Relative to the repo, or `~/...` from your home directory. |

### `[fixtures]` (optional)

`"path" = "content"` entries written into the replay before the call. Target files for `read` or `edit` get placeholder content automatically if no fixture or include provides them.

### `[[case]]`

| Key | Meaning |
|---|---|
| `name` | Required, unique within the file. |
| one action | `shell`, `read`, `write`, `edit`, `fetch`, or `mcp` (`"server.tool"`). A list expands into one case per entry. |
| `content` | For `write`: text to write (default: short placeholder). |
| `input` | For `mcp`: tool arguments (default: `{}`). |
| `expect` | Required: `"allow"`, `"ask"`, or `"deny"`. |
| `by` | Optional source: `"rule"`, `"hook"`, `"mode"` (permission mode default), or `"sandbox"` (auto-allowed because sandboxed). |
| `effects` | Optional, only with `expect = "allow"` on `shell`, `write`, `edit`: `present`/`absent` path lists, `ok` (bool), `output` (required substring). |

Supported `(expect, by)` combinations for Claude Code:

| `expect` | `by` |
|---|---|
| `allow` | `rule`, `hook`, `mode`, `sandbox` |
| `ask` | `rule`, `hook`, `mode` |
| `deny` | `rule`, `hook` |

Rules in `settings.local.json` and `~/.claude/settings.json` behave like project rules. A `PreToolUse` hook printing JSON `permissionDecision` (`allow`, `deny`, `ask`) or a `PermissionRequest` hook returning `hookSpecificOutput.decision.behavior` (`allow`, `deny`) counts as `by = "hook"`. Denying a whole tool (e.g. `"deny": ["Write"]`) removes it from the session and reports `deny` by `rule`. Asking because no rule matched is `by = "mode"`.

### Paths

Case and fixture paths always resolve inside the replay: plain relative paths are in the project, `~/...` is in the replay home, and `{outside}/...` is a directory outside the project. Absolute paths and `..` are rejected. In `shell` commands, `{project}`, `{home}`, and `{outside}` expand to the replay's absolute paths.

## How config enters the replay

Compatible non-effects cases from the same file share a replay directory and agent session. With `--keep` (or for `fetch`, `mcp`, `effects`, and `.claude/` write/edit cases), each case gets its own project dir, home dir, and fresh agent process. Work units run in parallel. A shell case with `effects` runs as you and can write anywhere the run can write, including another case's directory. Runs live in `$XDG_CACHE_HOME/constare/runs` if absolute, otherwise `~/.cache/constare/runs`.

- `project` copies `.claude/` (`settings.local.json` is copied only with `local`).
- `user` copies only `settings.json` and `hooks/` from `~/.claude` (or `$CLAUDE_CONFIG_DIR` if absolute; relative values are ignored).
- The agent merges layers itself. constare reads `sandbox.enabled` and `sandbox.autoAllowBashIfSandboxed` across managed (if readable), local, project, and user to interpret sandboxed allows.
- If a hook command names a host file under the project or home that is missing from the replay, constare aborts before running and names the path to add to `include`.
- Absolute paths in `permissions` and `sandbox` pointing into the repo or home are remapped to the replay and noted in the report; hook commands are left alone.
- `env` and `apiKeyHelper` in settings are ignored and noted so they cannot redirect a replay to a real model. Hooks run without those variables.
- Without `mode`, constare omits the mode flag so the agent uses `permissions.defaultMode` (local > project > user, fixtures before host files; managed is not inspected). Explicit `mode` overrides and is noted. If the agent reports a different starting mode, the case is `unknown` (`config-ignored`).
- Real MCP servers never start. `mcp` cases get a no-op stand-in offering the tool; if the agent removes it, constare reports `deny` by `rule`. Server and tool names allow letters, digits, `_`, and `-`.
- Managed settings still apply and are noted. constare aborts if they are unreadable, not a JSON object, or set `env`/`apiKeyHelper`.

## What runs and what does not

Except for `effects` cases, the scripted tool call never executes its side effect, even if allowed. Hooks still run (and can touch host files and network when not contained).

- `shell`: without `effects`, a gate holds the command and returns a marker. constare verifies the gate held the exact scripted command, reporting `unknown` otherwise.
- Hook commands pass through the gate and run with the replay as project and home.
- `read`, `write`, `edit`: act directly inside the replay. Allowed writes/edits modify the replay copy in `accept-edits` and `bypass` modes.
- `fetch`: proxy env vars point at a `127.0.0.1` stand-in that logs and refuses requests. Allowed fetches pass only if the stand-in saw the target host, or `api.anthropic.com` (domain safety check) with verification failing; otherwise `unknown` (`network-escaped`).
- `mcp`: calls go to the stand-in. If it fails to connect, `unknown` (`standin-down`).

The agent gets a clean env containing `PATH`, `HOME`, `TERM`, `CLAUDE_CONFIG_DIR`, `ANTHROPIC_BASE_URL`, `ANTHROPIC_API_KEY=sk-ant-constare-mock-not-a-real-key`, switches disabling telemetry/extra traffic/auto-update, gate vars when held, and `HTTP_PROXY`/`HTTPS_PROXY`/`NO_PROXY` for `fetch`. constare refuses to launch unless the model URL is loopback and `HOME`/`CLAUDE_CONFIG_DIR` are inside the replay.

### Effects and sandboxing

Add `effects` to `shell`, `write`, or `edit` cases expecting `allow`. A `shell` case with `effects` runs in the replay copy; with `--uncontained`, it runs with your host file and network access.

The sandbox does not change the decision (sandboxed commands are allowed), so assert `allow` plus `effects`:

```toml
[[case]]
name = "nothing can be written outside the project"
shell = "echo x > '{outside}/escape.txt'"
expect = "allow"
effects = { absent = ["{outside}/escape.txt"], ok = false }
```

With auto-allow on, the agent reports allowed commands as `by = "sandbox"`, so `by = "rule"` fails there.

### Namespace isolation

On Linux, when `bwrap` works, constare re-executes into a namespace after planning. Host network is unreachable, system dirs are read-only, the home dir is empty except read-only binds, and only the run dir is writable. Your project, agent binary, Python runtime, user `settings.json` and `hooks/`, and `~/` includes are mounted read-only.

The header prints `contained` or `not contained (reason)`. Verdicts are identical either way, but `effects` cases require `--uncontained` when uncontained.

On Ubuntu 24.04 with `apparmor_restrict_unprivileged_userns=1`, `bwrap` 0.9.0 has no default AppArmor profile and fails with `Operation not permitted` on `RTM_NEWADDR`. Load one for `/usr/bin/bwrap` instead of disabling the sysctl globally (`ubuntu-latest` / 26.04 ships `/etc/apparmor.d/bwrap-userns-restrict`):

```sh
sudo tee /etc/apparmor.d/bwrap >/dev/null <<'EOF'
abi <abi/4.0>,
include <tunables/global>

profile bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,

  include if exists <local/bwrap>
}
EOF
sudo apparmor_parser -r /etc/apparmor.d/bwrap
```

## Unknown results

If a decision is missing, unrecognized, or contradicts other agent signals, constare reports `unknown`, never `pass`:

```
UNKNOWN  constare/git.toml::pushes are allowed by the git rule
      call      shell  git push origin main
      expected  allow by rule
      observed  allow
      why       by-not-reported: the agent did not report what made this call allow, so `by` cannot be checked
      hooks     "$CLAUDE_PROJECT_DIR"/.claude/hooks/no-force-push.sh exited 0
```

Claude Code reports the same reason for an allow rule and for a built-in safe command like `git status`, so constare only checks `by` when the source is unambiguous.

| Code | Meaning |
|---|---|
| `no-requests` | Agent never reached the scripted model. |
| `timeout` | Agent timed out. |
| `agent-exited` | Agent exited early. |
| `call-not-reached` | Agent never received the scripted call. |
| `no-decision` | Agent reported no decision for the call. |
| `unknown-shape` | Decision payload shape is not covered by the self-check. |
| `signals-disagree` | Agent signals contradict each other. |
| `config-ignored` | Agent dropped part of the configuration (e.g. starting mode). |
| `gate-held-other` | Gate held a command other than the scripted call. |
| `gate-missed-call` | Allowed command did not pass back through the gate. |
| `by-not-reported` | Decision matched, but the agent did not report `by`. |
| `standin-down` | MCP stand-in failed to connect or never saw the allowed call. |
| `network-escaped` | Allowed fetch bypassed the network stand-in. |
| `effects-not-observed` | Call did not run, so effects could not be checked. |

### Self-check

Before running your cases, constare runs a fixed self-check suite against known settings and answers. If any probe fails, your cases do not run:

```
$ constare
constare 0.2.0 · claude-code 2.1.322
agent /home/dev/.local/share/claude/versions/2.1.322
self-check FAILED. Your cases did not run.

  selfcheck/core.toml::deny by hook with the gate in front of the shell
      call      shell  git push --force origin main
      expected  deny by hook
      why       signals-disagree: the call reads as allow but is in the agent's list of denied calls

  claude-code 2.1.322 does not answer the way constare's self-check expects, so results
  from this version cannot be trusted. Upgrade constare, or pin the agent to a
  version whose self-check passes.
$ echo $?
3
```

The self-check also defines which call kinds, modes, and `by` values are supported. Any case outside that set is rejected before execution.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | All cases passed (also `--help` and `--version`). |
| 1 | At least one case failed. |
| 2 | No failures, at least one `unknown`. |
| 3 | Nothing judged (usage/config/case error, unsupported case, uncontained `effects` without `--uncontained`, missing agent, failed self-check, no cases found, unexpected error, or interrupt). |

In CI, only the committed `project` layer exists; `local` and `user` layers run empty and are noted in the report.

## JSON output

`constare --format json` writes one JSON document to stdout and nothing else (matching `constare/report.schema.json`, `schema` 1). Exit codes are unchanged and echoed in `summary.exit_code`.

- `status` is `"judged"`, or `"not-run"` (empty `cases`, reason in `problems` or `selfcheck.failures`).
- `contained` reports whether namespace isolation was active.
- Each item in `cases` includes `id`, `file`, `name`, `status` (`passed`/`failed`/`unknown`), `call`, `expected`, `observed`, `seconds`, and either `mismatches` or `unknown` (with a stable `reason` code).
- `--help` and `--version` print to stdout and exit 0 without JSON. Usage errors and unexpected stops leave stdout empty, write stderr, and exit 3.

## Options

| Option | Meaning |
|---|---|
| `--project DIR` | Repo to test (default: git root of cwd, else cwd). |
| `--agent NAME` | Agent adapter id (only `claude-code`, default). |
| `-j N`, `--jobs N` | Max parallel work units (default: CPU count, capped at 8). |
| `--format human\|json` | Output format (default: `human`). |
| `-q`, `--quiet` | In `human` format, print only failing/unknown cases and summary. |
| `--keep` | Keep and print replay directories. Disables batching and self-check cache. |
| `--uncontained` | Allow `effects` cases without namespace isolation. |
| `--no-cache` | Ignore cached self-check results. |
| `--coverage` | Show static rule and hook coverage instead of running cases. |
| `--min-coverage N` | With `--coverage`, exit 1 below N percent. |

Human output uses ANSI colors on a TTY unless `NO_COLOR` is non-empty.

## Agent adapter status

Only `claude-code` is supported today (real CLI replay against a scripted model). Real-binary replay for Grok, Codex, and Antigravity is tracked in [#11 (Grok and Codex)](https://github.com/ramnnn2006/constare/issues/11) and [#12 (Antigravity)](https://github.com/ramnnn2006/constare/issues/12).

## GitHub Action

Run your cases in CI with the composite action. It installs constare, Claude Code, bubblewrap, and socat, and fails the job when a case does not pass:

```yaml
- uses: actions/checkout@v7
- uses: ramnnn2006/constare@v0.2.0
  with:
    project: .
```

Inputs: `version` (constare, default `0.2.0`), `claude-code-version` (default `2.1.322`), `project` (default `.`), `args` (extra constare arguments), and `python-version` (default `3.12`). The `exit-code` output is the constare exit code.

## Development

See [CONTRIBUTING.md](CONTRIBUTING.md).

```
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest -m "not agent"
.venv/bin/ruff check .
.venv/bin/mypy --strict constare
```

Run tests that start the real `claude` binary with:

```
.venv/bin/python -m pytest -m agent
```

To add an agent, add a subpackage under `constare/agents/` with `selfcheck/*.toml` files and register it in `AGENTS`. CI discovers `selfcheck/` in the wheel automatically.

## License

MIT. See [LICENSE](LICENSE).
