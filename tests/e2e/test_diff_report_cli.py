"""E2E: `pfs backup diff --format md|html` and `baseline diff` reports (1.1.0)."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services.retention import RetentionService
from tests.unit.test_config_checks import BASE

from .fake_ssh_server import FakeSSHServer

pytestmark = pytest.mark.e2e

RUN = ["backup", "run", "-d", "home-fw", "--config-only"]
HOSTILE_USER = BASE.replace(
    "</system>",
    "<user><name>&lt;script&gt;x&lt;/script&gt;</name><uid>2002</uid></user></system>",
)


def _output(result) -> str:
    return " ".join(((result.stdout or "") + (result.stderr or "")).split())


def _two_runs(cli_runner: CliRunner, config: AppConfig, ssh_server: FakeSSHServer) -> list[str]:
    """Back up BASE, then HOSTILE_USER. Returns [older, newer] config filenames."""
    for xml in (BASE, HOSTILE_USER):
        ssh_server.set_file("/cf/conf/config.xml", xml)
        result = cli_runner.invoke(app, RUN)
        assert result.exit_code == 0, _output(result)
    index = RetentionService(config.backup_policy.resolved_root, config.backup_policy).load_index(
        "home-fw"
    )
    configs = sorted(
        (r for r in index.records if r.backup_type.value == "config"), key=lambda r: r.sequence
    )
    return [configs[0].filename, configs[-1].filename]


def test_diff_md_html_and_output(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, tmp_path: Path
) -> None:
    old, new = _two_runs(cli_runner, seeded_config, ssh_server)

    text = cli_runner.invoke(app, ["backup", "diff", old, new])
    assert text.exit_code == 0, _output(text)
    assert "&lt;script&gt;x" in text.stdout
    assert "# Config changes" not in text.stdout

    md = cli_runner.invoke(app, ["backup", "diff", old, new, "--format", "md"])
    assert md.exit_code == 0, _output(md)
    assert md.stdout.startswith("# Config changes")
    assert "may contain secrets" in md.stdout
    assert "| users | Changed | User added: &lt;script&gt;x&lt;/script&gt; |" in md.stdout
    assert "```diff" in md.stdout

    target = tmp_path / "report.html"
    first = cli_runner.invoke(
        app, ["backup", "diff", old, new, "--format", "html", "--output", str(target)]
    )
    assert first.exit_code == 0, _output(first)
    page = target.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert "<script>" not in page
    assert "User added: &lt;script&gt;x&lt;/script&gt;" in page
    assert "Written to" in _output(first)

    again = cli_runner.invoke(
        app, ["backup", "diff", old, new, "--format", "html", "--output", str(target)]
    )
    assert again.exit_code == 1
    assert "Refusing to overwrite" in _output(again)
    assert target.read_text(encoding="utf-8") == page

    forced = cli_runner.invoke(
        app, ["backup", "diff", old, new, "--format", "md", "-o", str(target), "--force"]
    )
    assert forced.exit_code == 0, _output(forced)
    assert target.read_text(encoding="utf-8").startswith("# Config changes")

    bad = cli_runner.invoke(app, ["backup", "diff", old, new, "--format", "pdf"])
    assert bad.exit_code == 1
    assert "Unknown format" in _output(bad)


def test_baseline_diff_report(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, tmp_path: Path
) -> None:
    _two_runs(cli_runner, seeded_config, ssh_server)
    set_result = cli_runner.invoke(
        app, ["backup", "baseline", "set", "--run", "1", "-d", "home-fw"]
    )
    assert set_result.exit_code == 0, _output(set_result)

    target = tmp_path / "drift.md"
    result = cli_runner.invoke(
        app, ["backup", "baseline", "diff", "-d", "home-fw", "--format", "md", "-o", str(target)]
    )
    assert result.exit_code == 0, _output(result)
    report = target.read_text(encoding="utf-8")
    assert report.startswith("# Changes since the baseline")
    assert "run \\#1" not in report  # '#' needs no escape inside a line
    assert "run #1" in report and "run #2" in report

    html_result = cli_runner.invoke(
        app, ["backup", "baseline", "diff", "-d", "home-fw", "--format", "html"]
    )
    assert html_result.exit_code == 0, _output(html_result)
    assert "<h1>Changes since the baseline</h1>" in html_result.stdout
