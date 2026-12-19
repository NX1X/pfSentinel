"""E2E: the known-good baseline (1.1.0) against the fake SSH server."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.backup import ChangeCategory
from pfsentinel.models.config import AppConfig
from pfsentinel.services.notifications import AlertKind, NotificationService
from pfsentinel.services.retention import RetentionService
from tests.unit.test_config_checks import BASE

from .fake_ssh_server import FakeSSHServer

pytestmark = pytest.mark.e2e

RUN = ["backup", "run", "-d", "home-fw", "--config-only"]
NEW_RULE = BASE.replace(
    "</filter>",
    "<rule><tracker>200</tracker><type>block</type><interface>wan</interface>"
    "<descr>Block SSH</descr></rule></filter>",
)


def _output(result) -> str:
    # Rich folds long lines at the terminal width; join them for the checks.
    return " ".join(((result.stdout or "") + (result.stderr or "")).split())


@pytest.fixture
def alerts():
    sent: list[tuple[AlertKind, str, str]] = []

    def capture(self, kind, title, message):
        sent.append((kind, title, message))
        return {}

    with patch.object(NotificationService, "alert", capture):
        yield sent


def _index(config: AppConfig):
    return RetentionService(config.backup_policy.resolved_root, config.backup_policy).load_index(
        "home-fw"
    )


def _run(cli_runner: CliRunner):
    result = cli_runner.invoke(app, RUN)
    assert result.exit_code == 0, _output(result)
    return result


def test_drift_from_the_baseline_alerts_once(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    ssh_server.set_file("/cf/conf/config.xml", BASE)
    _run(cli_runner)
    set_result = cli_runner.invoke(
        app, ["backup", "baseline", "set", "--run", "1", "-d", "home-fw"]
    )
    assert set_result.exit_code == 0, _output(set_result)
    index = _index(seeded_config)
    assert index.baseline == index.records[0].relative_path
    assert index.records[0].pinned is True

    same = _run(cli_runner)
    assert "Same as the baseline" in same.stdout
    assert alerts == []

    ssh_server.set_file("/cf/conf/config.xml", NEW_RULE)
    drift = _run(cli_runner)
    assert "Changed since the baseline: firewall" in _output(drift)
    assert [k for k, _, _ in alerts] == [AlertKind.BASELINE_DRIFT]
    assert "firewall" in alerts[0][2]
    latest = _index(seeded_config).latest()
    assert latest is not None and latest.baseline_changes == [ChangeCategory.FIREWALL]

    _run(cli_runner)  # the same drift again: no second alert
    assert len(alerts) == 1

    diff = cli_runner.invoke(app, ["backup", "baseline", "diff", "-d", "home-fw"])
    assert diff.exit_code == 0, _output(diff)
    assert "Block SSH" in _output(diff)

    show = cli_runner.invoke(app, ["backup", "baseline", "show", "-d", "home-fw"])
    assert "firewall changed" in show.stdout


def test_baseline_run_cannot_be_unpinned_until_cleared(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    ssh_server.set_file("/cf/conf/config.xml", BASE)
    _run(cli_runner)
    (record,) = _index(seeded_config).records
    assert cli_runner.invoke(app, ["backup", "baseline", "set", record.filename]).exit_code == 0

    refused = cli_runner.invoke(app, ["backup", "unpin", record.filename])
    assert refused.exit_code == 1
    assert "baseline clear" in _output(refused)

    cleared = cli_runner.invoke(app, ["backup", "baseline", "clear", "-d", "home-fw"])
    assert cleared.exit_code == 0, _output(cleared)
    assert _index(seeded_config).baseline is None
    assert _index(seeded_config).records[0].pinned is True, "clear keeps the pin"
    assert cli_runner.invoke(app, ["backup", "unpin", record.filename]).exit_code == 0

    after = _run(cli_runner)
    assert "Same as the baseline" not in _output(after)
    assert "since the baseline" not in _output(after)


def test_no_baseline_means_no_comparison(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    ssh_server.set_file("/cf/conf/config.xml", BASE)
    _run(cli_runner)
    assert _index(seeded_config).records[0].baseline_changes is None
    show = cli_runner.invoke(app, ["backup", "baseline", "show", "-d", "home-fw"])
    assert "no baseline" in show.stdout
    diff = cli_runner.invoke(app, ["backup", "baseline", "diff", "-d", "home-fw"])
    assert diff.exit_code == 1


def test_run_of_all_devices_reports_dns_drift(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    """A run without -d also prints the baseline result; a DNS change is drift."""
    ssh_server.set_file("/cf/conf/config.xml", BASE)
    _run(cli_runner)
    assert (
        cli_runner.invoke(
            app, ["backup", "baseline", "set", "--run", "1", "-d", "home-fw"]
        ).exit_code
        == 0
    )

    all_devices = ["backup", "run", "--config-only"]
    same = cli_runner.invoke(app, all_devices)
    assert same.exit_code == 0, _output(same)
    assert "Same as the baseline" in _output(same)

    override = "<unbound><hosts><host>pve</host><descr>Business</descr></hosts></unbound>"
    ssh_server.set_file("/cf/conf/config.xml", BASE.replace("</pfsense>", f"{override}</pfsense>"))
    drift = cli_runner.invoke(app, all_devices)
    assert drift.exit_code == 0, _output(drift)
    assert "Changed since the baseline: dns" in _output(drift)
    assert [k for k, _, _ in alerts] == [AlertKind.BASELINE_DRIFT]
