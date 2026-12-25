"""The agent's environment is a value that cannot be built unless it is isolated."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from constare.agents.claude_code._process import MOCK_API_KEY, IsolatedEnv, IsolationError


def isolated(run: Path, **changes: str | None) -> dict[str, str]:
    """A complete, valid environment for a replay rooted at `run`, with some entries changed or removed."""
    variables: dict[str, str | None] = {
        "PATH": "/usr/bin:/bin",
        "HOME": str(run / "home"),
        "TERM": "dumb",
        "CLAUDE_CONFIG_DIR": str(run / "home" / ".claude"),
        "ANTHROPIC_BASE_URL": "http://127.0.0.1:41234",
        "ANTHROPIC_API_KEY": MOCK_API_KEY,
        "DISABLE_TELEMETRY": "1",
    }
    variables.update(changes)
    return {key: value for key, value in variables.items() if value is not None}


def test_an_isolated_environment_is_accepted(tmp_path: Path) -> None:
    variables = isolated(tmp_path)

    env = IsolatedEnv(tmp_path, variables)

    assert dict(env.vars) == variables


@pytest.mark.parametrize("address", ["http://127.0.0.1:1", "http://127.0.0.1:65535", "http://[::1]:8080"])
def test_a_loopback_model_address_is_accepted(tmp_path: Path, address: str) -> None:
    assert IsolatedEnv(tmp_path, isolated(tmp_path, ANTHROPIC_BASE_URL=address)).vars["ANTHROPIC_BASE_URL"] == address


@pytest.mark.parametrize(
    "address",
    [
        "https://api.anthropic.com",
        "http://api.anthropic.com:80",
        "https://127.0.0.1:8080",
        "http://localhost:8080",
        "http://127.0.0.1",
        "http://127.0.0.1:0",
        "http://127.0.0.1:080",
        "http://127.0.0.1:00080",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:8080/v1",
        "http://127.0.0.1:8080@example.com",
        "http://127.0.0.1.example.com:8080",
        "http://127.0.0.2:8080",
        "http://0.0.0.0:8080",
        " http://127.0.0.1:8080",
        "http://127.0.0.1:8080\n",
        "",
    ],
)
def test_a_model_address_that_is_not_loopback_is_refused(tmp_path: Path, address: str) -> None:
    with pytest.raises(IsolationError):
        IsolatedEnv(tmp_path, isolated(tmp_path, ANTHROPIC_BASE_URL=address))


@pytest.mark.parametrize("missing", ["PATH", "HOME", "CLAUDE_CONFIG_DIR", "ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"])
def test_an_environment_missing_a_required_variable_is_refused(tmp_path: Path, missing: str) -> None:
    with pytest.raises(IsolationError):
        IsolatedEnv(tmp_path, isolated(tmp_path, **{missing: None}))


@pytest.mark.parametrize(
    "extra",
    [
        "ANTHROPIC_AUTH_TOKEN",
        "CLAUDE_CODE_USE_BEDROCK",
        "AWS_PROFILE",
        "ALL_PROXY",
        "XDG_CONFIG_HOME",
        "SSH_AUTH_SOCK",
        "USER",
    ],
)
def test_a_variable_outside_the_fixed_set_is_refused(tmp_path: Path, extra: str) -> None:
    with pytest.raises(IsolationError, match="not a variable an agent process may have"):
        IsolatedEnv(tmp_path, isolated(tmp_path, **{extra: "1"}))


def test_a_real_looking_api_key_is_refused(tmp_path: Path) -> None:
    with pytest.raises(IsolationError):
        IsolatedEnv(tmp_path, isolated(tmp_path, ANTHROPIC_API_KEY="sk-ant-api03-something"))


@pytest.mark.parametrize("variable", ["HOME", "CLAUDE_CONFIG_DIR", "CLAUDE_CODE_SHELL_PREFIX", "CONSTARE_GATE_DIR"])
def test_a_path_outside_the_run_directory_is_refused(tmp_path: Path, variable: str) -> None:
    run, elsewhere = tmp_path / "run", tmp_path / "elsewhere"
    run.mkdir()
    elsewhere.mkdir()

    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run, **{variable: str(elsewhere)}))
    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run, **{variable: str(run / ".." / "elsewhere")}))
    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run, **{variable: "relative/path"}))
    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run, **{variable: str(run)}))


def test_a_home_that_links_out_of_the_run_directory_is_refused(tmp_path: Path) -> None:
    run, real_home = tmp_path / "run", tmp_path / "real-home"
    run.mkdir()
    real_home.mkdir()
    (run / "home").symlink_to(real_home)

    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run))


@pytest.mark.parametrize(
    "run",
    [
        Path("/tmp/claude/some-session/run"),
        Path("/private/tmp/claude/some-session/run"),
        Path(f"/tmp/claude-{os.getuid()}/some-session/run"),
        Path(f"/private/tmp/claude-{os.getuid()}/some-session/run"),
    ],
)
def test_a_run_directory_under_the_agents_temp_root_is_refused(run: Path) -> None:
    with pytest.raises(IsolationError):
        IsolatedEnv(run, isolated(run))


def test_a_relative_run_directory_is_refused() -> None:
    with pytest.raises(IsolationError):
        IsolatedEnv(Path("run"), isolated(Path("run")))


def test_the_environment_cannot_change_after_it_was_checked(tmp_path: Path) -> None:
    variables = isolated(tmp_path)
    env = IsolatedEnv(tmp_path, variables)

    variables["ANTHROPIC_BASE_URL"] = "https://api.anthropic.com"
    with pytest.raises(TypeError):
        env.vars["ANTHROPIC_BASE_URL"] = "https://api.anthropic.com"  # type: ignore[index]

    assert env.vars["ANTHROPIC_BASE_URL"] == "http://127.0.0.1:41234"


def test_the_refusal_says_what_is_wrong(tmp_path: Path) -> None:
    with pytest.raises(IsolationError, match="ANTHROPIC_BASE_URL"):
        IsolatedEnv(tmp_path, isolated(tmp_path, ANTHROPIC_BASE_URL="https://api.anthropic.com"))


def test_gate_variables_must_be_set_together_with_a_valid_nonce(tmp_path: Path) -> None:
    full = {
        "CLAUDE_CODE_SHELL_PREFIX": str(tmp_path / "private" / "gate" / "gate.sh"),
        "CONSTARE_GATE_DIR": str(tmp_path / "private" / "gate"),
        "CONSTARE_GATE_NONCE": "abc123",
    }
    assert IsolatedEnv(tmp_path, isolated(tmp_path, **full)).vars["CONSTARE_GATE_NONCE"] == "abc123"
    for omitted in full:
        partial = {**full, omitted: None}
        with pytest.raises(IsolationError, match="gate variables"):
            IsolatedEnv(tmp_path, isolated(tmp_path, **partial))
    for bad_nonce in ("", " ", "abc def", "abc\ndef", "abc\tdef"):
        with pytest.raises(IsolationError, match="CONSTARE_GATE_NONCE"):
            IsolatedEnv(tmp_path, isolated(tmp_path, **{**full, "CONSTARE_GATE_NONCE": bad_nonce}))


@pytest.mark.parametrize("no_proxy", ["127.0.0.1\nlocalhost", "127.0.0.1\rlocalhost", "127.0.0.1\t,localhost"])
def test_no_proxy_control_whitespace_is_refused(tmp_path: Path, no_proxy: str) -> None:
    with pytest.raises(IsolationError, match="NO_PROXY"):
        IsolatedEnv(tmp_path, isolated(tmp_path, NO_PROXY=no_proxy))


@pytest.mark.parametrize("path", ["", "usr/bin:/bin", "/usr/bin::/bin", "/usr/bin:."])
def test_empty_or_relative_path_is_refused(tmp_path: Path, path: str) -> None:
    with pytest.raises(IsolationError, match="PATH"):
        IsolatedEnv(tmp_path, isolated(tmp_path, PATH=path))


@pytest.mark.parametrize(
    "flag", ["DISABLE_TELEMETRY", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "DISABLE_AUTOUPDATER"]
)
def test_zero_disable_flag_is_refused(tmp_path: Path, flag: str) -> None:
    with pytest.raises(IsolationError, match=flag):
        IsolatedEnv(tmp_path, isolated(tmp_path, **{flag: "0"}))
