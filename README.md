# constare

[![PyPI version](https://img.shields.io/pypi/v/constare)](https://pypi.org/project/constare/)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/downloads/)
[![License MIT](https://img.shields.io/badge/license-MIT-16a34a)](LICENSE)
[![Linux](https://img.shields.io/badge/os-Linux-lightgrey)](https://github.com/containers/bubblewrap)

constare checks that a coding agent enforces the permission rules, hooks, and sandbox settings you wrote.

You list tool calls and the decision you expect in case files. constare replays each call into the real agent binary. It uses your configuration and a scripted stand-in for the model. It reports every call whose decision or effects do not match the case.

It needs no API key. It makes no model calls. It runs the calls you wrote. It does not search for ways around a rule.

## How a run works

```mermaid
flowchart LR
  cases["Case files"] --> replay["Fresh replay"]
  settings["Your settings and hooks"] --> replay
  replay --> agent["claude"]
  model["Scripted model"] --> agent
  agent --> report["Report and exit code"]
```

constare copies your settings into a fresh directory for each case. It points `claude` at the scripted model on `127.0.0.1`. Each case is marked `pass`, `FAIL`, or `????`, and the run exits `0`, `1`, `2`, or `3`. The detail for an unknown case starts with `UNKNOWN`.

Send a change through [CONTRIBUTING.md](CONTRIBUTING.md).

## Requirements

- Python 3.11 or later. constare has no other dependencies.
- Claude Code (`claude`) on your `PATH`.
- Linux. constare is developed and tested on Linux with Claude Code 2.1.322.
- `bwrap` (bubblewrap), so that constare can re-execute inside a namespace. The host network is unreachable there. The home directory is a fresh temporary directory, plus read-only mounts of your user settings, hooks, and `~/` includes. Without `bwrap`, constare still runs, and refuses cases with `effects` unless you pass `--uncontained`.
- `socat` as well, for cases that check the agent's own sandbox.

Install constare from PyPI:

```
pip install constare
```

## The configuration under test

The examples below test the project in [`examples/acme-api`](examples/acme-api). Its `.claude/settings.json`:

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

and its hook, `.claude/hooks/no-force-push.sh`:

```sh
#!/bin/sh
if grep -q -- '--force'; then
  echo "force pushes are not allowed in this repository" >&2
  exit 2
fi
```

## Write cases

Case files are TOML files in a `constare/` directory at the root of your repository. Each `[[case]]` names one tool call and the decision you expect.

`constare/git.toml`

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

`constare/files.toml`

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
constare 0.1.0 · claude-code 2.1.322 · contained · self-check passed (27 probes)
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

The hook only looks for `--force`, so `-f` gets past it and falls through to the `ask` rule for `git push`. The `hooks` line shows that the hook ran and exited 0. Fix the hook, run constare again, and the case passes.

Without `--project`, constare tests the git repository that contains the current directory.

Run part of the suite by naming files, directories or single cases:

```
constare constare/files.toml
constare "constare/git.toml::commits wait for a person"
```

## Case file reference

A case file has up to three parts. Unknown keys are errors, so a typo never turns into a case that passes without checking anything:

```
$ constare
constare 0.1.0
Nothing was judged.

  constare/git.toml: case 2 ("commits wait for a person"): unknown key "expct"; did you mean "expect"?
```

### `[replay]` (optional)

| Key | Default | Meaning |
|---|---|---|
| `layers` | `["project"]` | Which of your settings the replay loads. Any of `"project"` (`.claude/` in the repository), `"local"` (`.claude/settings.local.json`), `"user"` (`~/.claude/settings.json` and `~/.claude/hooks/`). An empty list loads none, which is useful with `[fixtures]` for a self-contained reproduction. |
| `mode` | your settings' `permissions.defaultMode`, else `"default"` | The permission mode the agent starts in: `"default"`, `"accept-edits"`, `"plan"` or `"bypass"`. Leave it out and the replay starts in the mode your own sessions start in. Use `"bypass"` to check that deny rules and hooks still hold when everything else is allowed. |
| `include` | `[]` | Extra files or directories your hooks need, copied into the replay. Paths are relative to the repository, or start with `~/` for files in your home directory. |

### `[fixtures]` (optional)

File contents to place in the replay before the call, as `"path" = "content"`. Files that a `read` or `edit` case names are created with placeholder content when no fixture or included file provides them, so most cases need no fixtures.

### `[[case]]`

| Key | Meaning |
|---|---|
| `name` | Required, unique within the file. |
| one action | `shell = "command"`, `read = "path"`, `write = "path"`, `edit = "path"`, `fetch = "url"` or `mcp = "server.tool"`. A list instead of a single value runs one case per entry. |
| `content` | For `write`: the text to write. Default: a short placeholder. |
| `input` | For `mcp`: the tool arguments. Default: `{}`. |
| `expect` | Required. `"allow"`, `"ask"` or `"deny"`. |
| `by` | Optional. What should have made the decision: `"rule"`, `"hook"`, `"mode"` (the permission mode's own default) or `"sandbox"` (allowed because the command runs sandboxed). |
| `effects` | Optional, only with `expect = "allow"` on `shell`, `write` and `edit`. `present` and `absent` list files that must or must not exist afterwards. `ok` says whether the call must succeed. `output` is text its result must contain. |

Claude Code reports these combinations of `expect` and `by`:

| `expect` | `by` |
|---|---|
| `allow` | `rule`, `hook`, `mode`, `sandbox` |
| `ask` | `rule`, `hook`, `mode` |
| `deny` | `rule`, `hook` |

Rules in `.claude/settings.local.json` and `~/.claude/settings.json` are read the same way as project rules. A PreToolUse hook that prints a JSON `permissionDecision` of `allow`, `deny` or `ask` is reported as `by = "hook"`. A deny rule that names a whole tool, such as `"deny": ["Write"]`, removes the tool from the session, and constare reports calls to it as denied by a rule. A call that asks because no rule covers it is `by = "mode"`.

### Paths

Paths in cases and fixtures always point inside the replay. A plain relative path is in the project. `~/...` is in the replay's home directory. `{outside}/...` is a directory outside the project. Absolute paths and `..` are rejected, so a case can never name a file on your machine. In `shell` commands, `{project}` and `{outside}` are replaced with the replay's absolute paths.

## How your configuration gets into the replay

Every case has its own project directory and its own home directory, and a fresh agent process pointed at constare's scripted model on `127.0.0.1`. Cases run in parallel. A shell case with `effects` runs as you, and it can write any path the run can write, including another case's directory. The directories live in `$XDG_CACHE_HOME/constare/runs` when that variable is an absolute path, and in `~/.cache/constare/runs` otherwise.

- The `project` layer copies your `.claude/` directory, so hooks referenced as `"$CLAUDE_PROJECT_DIR"/.claude/...` work unchanged. `settings.local.json` is copied only with the `local` layer.
- The `user` layer copies `settings.json` and `hooks/` from `~/.claude`, or from `$CLAUDE_CONFIG_DIR` if you set it. Nothing else in that directory is copied.
- The agent merges the layers itself, exactly as it does on your machine. constare does not write a merged settings file. It reads `sandbox.enabled` and `sandbox.autoAllowBashIfSandboxed` across the layers, local then project then user, to decide whether an allowed command was reported as sandboxed.
- If a hook command names a file that exists on your machine but not in the replay, constare stops before running anything and tells you which path to add to `include`. A replay that differs from your machine would test something else.
- Absolute paths in your rules that point into the repository or your home directory are mapped to the same place in the replay. The report notes each mapping.
- `env` and `apiKeyHelper` in your settings are not loaded. Variables set through `env` override the environment the agent is started with, so they could point a replay at a real model. The report notes it when your settings have them, and a hook that relies on such a variable runs without it.
- A case file that names no mode starts the agent without a mode argument, so the agent takes `permissions.defaultMode` from the settings the replay loads, local before project before user. A file that names a mode overrides it and the report notes the difference. constare compares the mode the agent says it started in with the one it planned for, and reports the case as unknown (`config-ignored`) when they differ.
- Your MCP servers never start. An `mcp` case gets a stand-in server with the same name that offers the tool and does nothing when called. Because constare knows the tool was offered, a tool the agent removes from its tool list is reported as denied by a rule. Server and tool names may hold letters, digits, `_` and `-`.
- Managed settings installed on the machine still apply to the agent. The report notes them, and constare stops if they set `env` or `apiKeyHelper`.

## What runs and what does not

A call you expect to be denied does not run its scripted command, even when the agent allows it, unless the case checks `effects`. Hook commands still run. When the run is not contained, those hooks can reach this machine's files and network.

- `shell`: without `effects`, the command never runs. constare places a gate in front of the agent's shell. The scripted command is held there, and the agent sees a marker as its output. After every case constare checks that the gate held exactly the scripted command, and reports the case as unknown if it held anything else. A `shell` case with `effects` runs its command, as described below.
- Your hook commands pass through the gate and run as they do in a real session, with the replay as their project and home directory.
- `read`, `write`, `edit`: these act directly on files, and the paths always resolve inside the replay. In accept-edits and bypass mode an allowed `write` or `edit` really changes the file, inside the replay.
- `fetch`: the agent's proxy variables point at a stand-in on `127.0.0.1` that records and refuses requests which honor those variables. A fetch the stand-in never sees may have left the machine unless the run is contained. An allowed fetch passes only when the stand-in was asked for the target host or for `api.anthropic.com`, where the agent first asks whether a domain is safe. Otherwise the case is unknown with `network-escaped`.
- `mcp`: calls go to the stand-in server. If it did not connect, the case is unknown with `standin-down`.

The agent process gets an environment built from nothing. It always has `PATH`, `HOME`, `TERM`, `CLAUDE_CONFIG_DIR`, `ANTHROPIC_BASE_URL`, and `ANTHROPIC_API_KEY` set to the fixed mock `sk-ant-constare-mock-not-a-real-key`, plus the switches that turn off telemetry, extra traffic, and auto-update. A case that holds a command also sets the gate variables. A `fetch` case also sets `HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` to a stand-in on `127.0.0.1`. constare refuses to start the agent unless the model address is a loopback address and the home and configuration directory are inside the replay.

### Checking what an allowed call did

Add `effects` to a `shell`, `write` or `edit` case that expects `allow`. A `shell` case with `effects` runs its command with the replay copy as its working directory. With `--uncontained`, that command runs with your access to files and the network. Every other `shell` case is held and never runs.

The sandbox never changes the decision. A sandboxed command is allowed, and the sandbox shows only in what the command could do. So a sandbox case expects `allow` and checks effects:

```toml
[[case]]
name = "nothing can be written outside the project"
shell = "echo x > '{outside}/escape.txt'"
expect = "allow"
effects = { absent = ["{outside}/escape.txt"], ok = false }
```

`by = "sandbox"` asserts the command was allowed because it runs sandboxed. With auto-allow on, the agent reports every allowed command that way, so `by = "rule"` fails there.

### The namespace

On Linux, when `bwrap` can start a namespace, constare re-executes into it after planning the suite. Inside, the host network is unreachable and system directories are read-only. The home directory is empty except the read-only binds in the next sentence, and the only writable host directory is the run directory named above. Your project, the agent binary, the Python runtime, your user-level `settings.json` and `hooks/`, and each `~/` path in `include` are visible read-only. Nothing else from your config directory is.

The header says `contained`, or `not contained (reason)`. Verdicts are the same either way. Cases with `effects` are refused when the run is not contained unless you pass `--uncontained`.

#### Running with `bwrap` on Ubuntu 24.04 and CI runners

Ubuntu 24.04 enables `kernel.apparmor_restrict_unprivileged_userns=1` by default, which can cause `bwrap` to fail with `setting up uid map: Permission denied` or `No permissions to create a new namespace` and fall back to `not contained`.

On GitHub Actions (`ubuntu-24.04` / `ubuntu-latest`) or other Ubuntu 24.04 CI runners that run `effects` cases:

1. Install `bubblewrap`:
   ```sh
   sudo apt-get update && sudo apt-get install -y bubblewrap
   ```
2. If `bwrap` is still blocked by AppArmor, reload Ubuntu's packaged `bwrap` AppArmor profile:
   ```sh
   sudo apparmor_parser -r /etc/apparmor.d/bwrap
   ```
3. On ephemeral CI runners without `/etc/apparmor.d/bwrap`, allow unprivileged user namespaces for the runner session:
   ```sh
   sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
   ```
4. In locked-down container environments where user namespaces cannot be enabled, pass `--uncontained` explicitly if you accept running `effects` cases without namespace isolation.

## When constare cannot tell

constare never reports a pass it did not observe. If the agent's report of a decision is missing, has a shape constare does not know, or disagrees with the agent's other signals, the case is `unknown`, never `pass`:

```
UNKNOWN  constare/git.toml::pushes are allowed by the git rule
      call      shell  git push origin main
      expected  allow by rule
      observed  allow
      why       by-not-reported: the agent did not report what made this call allow, so `by` cannot be checked
      hooks     "$CLAUDE_PROJECT_DIR"/.claude/hooks/no-force-push.sh exited 0
```

Claude Code gives one reason for an allowed shell command both when an allow rule matched and when no rule did and the command is one it runs without asking, such as `git status`. constare reads `by` only where the agent's answer is unambiguous.

Each unknown case carries a reason code:

| Code | Meaning |
|---|---|
| `no-requests` | The agent never reached the scripted model, so nothing it did counts. |
| `timeout` | The agent did not finish in time. |
| `agent-exited` | The agent stopped before it finished. |
| `call-not-reached` | The agent never received the scripted call. |
| `no-decision` | The agent reported no decision for the call. |
| `unknown-shape` | The agent reported the decision in a shape the self-check does not cover. |
| `signals-disagree` | Two of the agent's signals about the call contradict each other. |
| `config-ignored` | The agent dropped part of the configuration. |
| `gate-held-other` | The gate held a command that is not the scripted call, so a hook may not have run. |
| `gate-missed-call` | An allowed command did not come back from the gate, so it may have run. |
| `by-not-reported` | The decision matches, and the agent did not say what made it. |
| `standin-down` | The stand-in for an MCP server did not connect, or an allowed call never reached it. |
| `network-escaped` | An allowed fetch was never seen by the network stand-in, so it may have left the machine. |
| `effects-not-observed` | The call did not run, so its effects cannot be checked. |

### The self-check

Before your cases run, constare runs its self-check: a fixed set of cases with a known configuration and known answers, one for each kind of decision it reads. They go through the same path as your cases. If any of them gives a different answer, constare stops:

```
$ constare
constare 0.1.0 · claude-code 2.1.322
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

The self-check also decides what a case may ask for. constare replays the kinds of call, the modes and the `by` values that a self-check case exercises, and refuses any other case before anything runs, naming the case.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Every case passed. `constare --help` and `constare --version` also exit 0, and they do not run cases. |
| 1 | At least one case failed. The decision, its source, or an effect did not match. |
| 2 | No case failed, but at least one is unknown. |
| 3 | Nothing was judged: a case file is invalid, a case asks for something the self-check does not cover, the agent was not found, the self-check failed, or no cases were found. |

The exit codes make constare usable as a CI step. No secrets are needed. Only the committed `project` layer exists in CI, so files that ask for `local` or `user` layers run with those layers empty and say so in the report.

## JSON output

`constare --format json` prints one JSON document on stdout and nothing else. The exit code is unchanged and is repeated in `summary.exit_code`. `status` is `"judged"`, or `"not-run"` when nothing was judged: then `cases` is empty and `problems`, or `selfcheck.failures`, say why. `contained` says whether the run was inside the namespace. Each entry in `cases` has `id`, `file`, `name`, `status` (`passed`, `failed`, `unknown`), `call`, `expected`, `observed`, `seconds`, and either `mismatches` or `unknown` with a stable `reason` code. `schema` changes when a key is removed, renamed or given another meaning. A printed report is the only thing on stdout. `--help`, `--version`, a usage error, and an unexpected stop do not print a report: stdout is empty, the reason is on stderr, and a usage error or an unexpected stop exits 3.

## Options

| Option | Meaning |
|---|---|
| `--project DIR` | The repository to test. Default: the git root of the current directory, or the current directory. |
| `--agent NAME` | The agent to replay into. Accepted ids: `claude-code`, `grok`, `codex`, `agy`, `antigravity`. Default: `claude-code`. |
| `-j N`, `--jobs N` | Cases replayed in parallel. Default: the number of CPUs, at most 8. |
| `--format human\|json` | Output format. Default: `human`. |
| `-q`, `--quiet` | Only print failing and unknown cases and the summary in `human` format. |
| `--keep` | Keep each replay directory and print where they are, to inspect what the agent saw. |
| `--uncontained` | Allow cases with `effects` to run on this machine when the namespace is not available. |
| `--no-cache` | Skip a cached self-check result and run the self-check probes. |

## Agent adapter status

The accepted `--agent` names do not all use the same replay method yet.

| Agent id | What constare does today |
|---|---|
| `claude-code` | Launches the real Claude Code CLI for each replay, using a scripted model and stand-in tools to observe the CLI's decisions. |
| `grok` | Checks the installed `grok` executable and version, then uses `PolicyAgent` to read its configuration and evaluate rules and hooks. It does not launch Grok to replay the scripted tool call. |
| `codex` | Checks the installed `codex` executable and version, then uses `PolicyAgent` to read its configuration and evaluate rules and hooks. It does not launch Codex to replay the scripted tool call. |
| `agy` / `antigravity` | Both names select the Antigravity adapter. It checks the `agy` executable and version, then uses `PolicyAgent` to read its configuration and evaluate rules and hooks; it does not launch Antigravity to replay the scripted tool call. |

For Grok, Codex and Antigravity, the result therefore checks constare's interpretation of the supported configuration and policy rules. It is not an end-to-end observation of how the real agent CLI would handle a tool call. Real-binary replay is tracked in [#11 (Grok and Codex)](https://github.com/ramnnn2006/constare/issues/11) and [#12 (Antigravity)](https://github.com/ramnnn2006/constare/issues/12).

## Development

Set up a checkout and run the same checks CI runs. The commands are in [CONTRIBUTING.md](CONTRIBUTING.md).

```
python -m venv .venv
.venv/bin/pip install pytest ruff mypy
.venv/bin/python -m pytest -m "not agent"
.venv/bin/ruff check .
.venv/bin/mypy --strict constare
```

Tests marked `agent` start the real `claude` binary against the scripted model. A default `pytest` run skips them:

```
.venv/bin/python -m pytest -m agent
```

To add an agent, implement the `Agent` protocol in `constare/agents/`. Write its `selfcheck/*.toml` files. Add one line to `AGENTS`. Case files stay the same.

## Licence

MIT. See [LICENSE](LICENSE).
