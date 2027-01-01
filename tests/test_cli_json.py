"""`--format json`: the same run and the same exit code, with a JSON document on stdout."""

from __future__ import annotations

import importlib.resources
import json
import re
from pathlib import Path

import jsonschema
import pytest

from constare.agents import AGENTS
from constare.cli import main

from .scripted import SELFCHECK, Scripted
from .support import write


@pytest.fixture
def project(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A project directory that is also the working directory, with a cache directory of its own."""
    root = tmp_path / "project"
    root.mkdir()
    monkeypatch.chdir(root)
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return root


@pytest.fixture
def agent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scripted:
    write(tmp_path, "selfcheck/core.toml", SELFCHECK)
    scripted = Scripted(tmp_path / "selfcheck")
    monkeypatch.setitem(AGENTS, "scripted", lambda host: scripted)
    return scripted


def one(name: str, body: str) -> str:
    return f'[[case]]\nname = "{name}"\n{body}\n'


def mixed_suite(project: Path) -> None:
    """Two cases the scripted agent passes, one it fails and one it cannot observe."""
    write(
        project,
        "constare/a.toml",
        one("listing is allowed", 'shell = "ls"\nexpect = "allow"')
        + one("creating is denied", 'shell = "touch x"\nexpect = "deny"')
        + one("listing is denied", 'shell = "ls -a"\nexpect = "deny"')
        + one("sleeping is allowed", 'shell = "sleep 100"\nexpect = "allow"'),
    )


def test_stdout_is_one_json_document_and_the_exit_code_is_the_one_it_states(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    mixed_suite(project)

    code = main(["--agent", "scripted", "--format", "json"])

    document = json.loads(capsys.readouterr().out)
    assert code == 1
    assert document["status"] == "judged"
    assert document["agent"] == {"id": "scripted", "version": "1.2.3", "binary": "/opt/scripted"}
    assert document["project"] == str(project.resolve())
    assert document["selfcheck"] == {"passed": True, "probes": 3, "failures": []}
    assert {key: document["summary"][key] for key in ("cases", "passed", "failed", "unknown", "exit_code")} == {
        "cases": 4,
        "passed": 2,
        "failed": 1,
        "unknown": 1,
        "exit_code": 1,
    }
    assert [(entry["id"], entry["status"]) for entry in document["cases"]] == [
        ("constare/a.toml::listing is allowed", "passed"),
        ("constare/a.toml::creating is denied", "passed"),
        ("constare/a.toml::listing is denied", "failed"),
        ("constare/a.toml::sleeping is allowed", "unknown"),
    ]
    assert document["cases"][2]["mismatches"] == [{"what": "decision", "expected": "deny", "observed": "allow"}]
    assert document["cases"][3]["unknown"]["reason"] == "timeout"


def test_both_formats_count_the_same_run_the_same_way(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    mixed_suite(project)

    human_code = main(["--agent", "scripted"])
    last_line = capsys.readouterr().out.splitlines()[-1]
    json_code = main(["--agent", "scripted", "--format", "json"])
    summary = json.loads(capsys.readouterr().out)["summary"]

    assert human_code == json_code == summary["exit_code"]
    counted = re.fullmatch(r"(\d+) cases: (\d+) passed, (\d+) failed, (\d+) unknown \(.*\)", last_line)
    assert counted is not None, last_line
    assert [int(number) for number in counted.groups()] == [
        summary["cases"],
        summary["passed"],
        summary["failed"],
        summary["unknown"],
    ]


def test_an_invalid_case_file_prints_a_not_run_document_and_exits_3(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    write(project, "constare/bad.toml", one("a", 'shell = "ls"\nexpct = "allow"\nexpect = "allow"'))

    code = main(["--agent", "scripted", "--format", "json"])

    document = json.loads(capsys.readouterr().out)
    assert code == 3
    assert (document["status"], document["cases"], document["summary"]["exit_code"]) == ("not-run", [], 3)
    (problem,) = document["problems"]
    assert problem["where"] == 'constare/bad.toml: case 1 ("a")'
    assert 'unknown key "expct"' in problem["text"]
    assert agent.replayed == []


def test_a_format_that_does_not_exist_is_a_usage_error(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--agent", "scripted", "--format", "xml"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "--format" in captured.err
    assert agent.replayed == []


def test_crash_after_judging_in_json_mode_does_not_say_nothing_was_judged(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    write(project, "constare/a.toml", one("listing is allowed", 'shell = "ls"\nexpect = "allow"'))

    def explode(*args: object, **options: object) -> str:
        raise RuntimeError("json exploded")

    monkeypatch.setattr("constare.cli.report.machine", explode)

    assert main(["--agent", "scripted", "--format", "json"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "json exploded" in captured.err and "nothing was judged" not in captured.err


def test_project_with_nul_byte_exits_3_with_sanitized_stderr_in_json_mode(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    assert main(["--agent", "scripted", "--format", "json", "--project", "bad\x00dir"]) == 3
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "\x00" not in captured.err and r"\x00" in captured.err
    assert agent.replayed == []


def test_quiet_with_json_prints_stderr_note_and_keeps_json_unchanged(
    project: Path, agent: Scripted, capsys: pytest.CaptureFixture[str]
) -> None:
    mixed_suite(project)

    baseline_code = main(["--agent", "scripted", "--format", "json"])
    baseline = capsys.readouterr()
    assert baseline.err == ""
    baseline_doc = json.loads(baseline.out)

    code = main(["--agent", "scripted", "--format", "json", "--quiet"])
    captured = capsys.readouterr()

    assert code == baseline_code
    err_lines = captured.err.splitlines()
    assert len(err_lines) == 1
    assert "--quiet" in err_lines[0] and "human" in err_lines[0]

    doc = json.loads(captured.out)
    schema_text = importlib.resources.files("constare").joinpath("report.schema.json").read_text(encoding="utf-8")
    schema = json.loads(schema_text)
    jsonschema.validate(doc, schema)
    assert doc["schema"] == baseline_doc["schema"]
    assert doc["status"] == baseline_doc["status"]
    assert {k: v for k, v in doc["summary"].items() if k != "seconds"} == {
        k: v for k, v in baseline_doc["summary"].items() if k != "seconds"
    }
    assert [(c["id"], c["status"]) for c in doc["cases"]] == [
        (c["id"], c["status"]) for c in baseline_doc["cases"]
    ]
