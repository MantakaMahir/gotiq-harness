"""Phase 5 docs, CLI edges, CI and contributor health tests."""

from __future__ import annotations

import json
import shlex
from pathlib import Path

import pytest

from gotiq.cli import (
    EXIT_ERROR,
    EXIT_FINDINGS,
    EXIT_OK,
    EXIT_UNFINISHED,
    EXIT_USAGE,
    main,
)
from gotiq.doctor import FAIL, run_checks
from gotiq.range import make_range_server
from gotiq.service import Harness


# ---- 5.10 exit codes -------------------------------------------------------


def test_usage_exit_code_is_separate_from_finding_code(capsys):
    assert EXIT_USAGE == 64
    assert EXIT_FINDINGS == 2
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--target", "http://127.0.0.1:9"])
    assert exc.value.code == EXIT_USAGE
    assert "usage:" in capsys.readouterr().err


def test_help_documents_exit_codes(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help"])
    assert exc.value.code == 0
    text = capsys.readouterr().out
    assert "64" in text
    assert "usage" in text.lower()
    assert "2" in text
    with pytest.raises(SystemExit) as exc:
        main(["scan", "--help"])
    assert exc.value.code == 0
    scan_help = capsys.readouterr().out
    assert "64" in scan_help
    assert "unfinished" in scan_help.lower()


# ---- 5.10 rough CLI edges --------------------------------------------------


def test_runs_prints_multiline_task_on_one_line(tmp_path, capsys):
    store = Harness(tmp_path).store
    task = "first line\nsecond line that is quite long " + ("x" * 120)
    store.save_run_summary(
        "run-20260102-000000-aaaa",
        {
            "id": "run-20260102-000000-aaaa",
            "status": "final",
            "stage": "report",
            "model": "scripted",
            "turns": 3,
            "task": task,
            "started_at": "2026-01-02T00:00:00+00:00",
        },
    )
    assert main(["runs", "--path", str(tmp_path)]) == EXIT_OK
    lines = [line for line in capsys.readouterr().out.splitlines() if line.strip()]
    assert len(lines) == 1
    assert "\n" not in lines[0]
    assert lines[0].endswith("...")
    assert "first line second line" in lines[0]


def test_init_refuses_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "typo"
    assert main(["init", "--path", str(missing)]) == EXIT_ERROR
    assert not missing.exists()
    err = capsys.readouterr().err
    assert "does not exist" in err


@pytest.mark.parametrize(
    "argv",
    [
        ["set", "title", "x"],
        ["add", "scope.allow", "http://127.0.0.1:9"],
        ["mode", "pro"],
        ["advance"],
        ["close", "--reason", "no finding"],
        ["surface", "--skip", "EP-1", "--reason", "wont test"],
        [
            "hypothesis",
            "add",
            "--title",
            "t",
            "--bug-class",
            "b",
            "--target",
            "GET /x",
            "--why",
            "w",
            "--impact",
            "i",
            "--test-plan",
            "p",
        ],
        ["evidence", "add", "--kind", "request", "--summary", "s"],
    ],
)
def test_commands_without_a_case_leave_no_lock_artifacts(tmp_path, argv, capsys):
    assert main([*argv, "--path", str(tmp_path)]) == EXIT_ERROR
    assert not (tmp_path / ".gotiq").exists()
    assert "No Gotiq case" in capsys.readouterr().err


def test_doctor_reports_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "missing"
    results = run_checks(missing)
    assert len(results) == 1
    assert results[0].status == FAIL
    assert "does not exist" in results[0].detail
    assert main(["doctor", "--path", str(missing), "--json"]) == EXIT_ERROR
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is False
    assert payload["checks"][0]["id"] == "project_folder"


def test_install_checks_config_before_creating_a_case(tmp_path, capsys):
    bad = "{ this is not valid json"
    config = tmp_path / ".mcp.json"
    config.write_text(bad, encoding="utf-8")
    assert main(["install", "claude", "--path", str(tmp_path)]) == EXIT_ERROR
    assert not (tmp_path / ".gotiq").exists()
    assert config.read_text(encoding="utf-8") == bad
    assert "not valid JSON" in capsys.readouterr().err


def test_setup_refuses_missing_project_folder(tmp_path, capsys):
    missing = tmp_path / "missing"
    assert main(["setup", "--path", str(missing)]) == EXIT_ERROR
    assert not missing.exists()
    assert "does not exist" in capsys.readouterr().err


# ---- 5.10 second range on the same port ------------------------------------


def test_second_range_on_same_port_errors_clearly():
    with make_range_server(mode="vulnerable") as first:
        with pytest.raises(OSError) as exc:
            make_range_server(port=first.port, mode="fixed")
        message = str(exc.value)
        assert "cannot bind" in message
        assert str(first.port) in message
        # The first range keeps serving its own mode.
        from urllib.request import urlopen

        body = json.loads(urlopen(first.url + "/", timeout=5).read().decode("utf-8"))
        assert body["mode"] == "vulnerable"


# ---- helpers used by the remaining tests -----------------------------------
