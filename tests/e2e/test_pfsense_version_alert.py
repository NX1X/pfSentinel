"""E2E: alert 1011 when pfSense was updated (1.1.0), against the fake SSH server."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services.notifications import AlertKind, NotificationService
from pfsentinel.services.retention import RetentionService
from tests.unit.test_config_checks import BASE

from .fake_ssh_server import FakeSSHServer

pytestmark = pytest.mark.e2e

RUN = ["backup", "run", "-d", "home-fw", "--config-only"]


def _config(version: str) -> str:
    return BASE.replace("<pfsense>", f"<pfsense>\n  <version>{version}</version>", 1)


def _output(result) -> str:
    return " ".join(((result.stdout or "") + (result.stderr or "")).split())


@pytest.fixture
def alerts():
    sent: list[tuple[AlertKind, str, str]] = []

    def capture(self, kind, title, message):
        sent.append((kind, title, message))
        return {}

    with patch.object(NotificationService, "alert", capture):
        yield sent


def _latest(config: AppConfig):
    index = RetentionService(config.backup_policy.resolved_root, config.backup_policy).load_index(
        "home-fw"
    )
    return index.latest()


def test_an_upgrade_sends_one_alert(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    ssh_server.set_file("/cf/conf/config.xml", _config("23.3"))
    ssh_server.set_file("/etc/version", "2.7.2-RELEASE\n")
    assert cli_runner.invoke(app, RUN).exit_code == 0
    first = _latest(seeded_config)
    assert first is not None
    assert (first.pfsense_version, first.config_version) == ("2.7.2-RELEASE", "23.3")
    assert alerts == []

    ssh_server.set_file("/cf/conf/config.xml", _config("24.0"))
    ssh_server.set_file("/etc/version", "2.8.0-RELEASE\n")
    result = cli_runner.invoke(app, RUN)
    assert result.exit_code == 0, _output(result)

    assert [k for k, _, _ in alerts] == [AlertKind.PFSENSE_UPDATED]
    assert "pfSense release: 2.7.2-RELEASE -> 2.8.0-RELEASE" in alerts[0][2]
    assert "Config version: 23.3 -> 24.0" in alerts[0][2]
    assert "pfSense updated: pfSense release: 2.7.2-RELEASE -> 2.8.0-RELEASE" in _output(result)

    again = cli_runner.invoke(app, RUN)
    assert again.exit_code == 0
    assert len(alerts) == 1, "no new alert while the version stays the same"


def test_no_release_file_means_no_release_and_no_alert(
    cli_runner: CliRunner, seeded_config: AppConfig, ssh_server: FakeSSHServer, alerts
) -> None:
    ssh_server.set_file("/cf/conf/config.xml", _config("23.3"))
    assert cli_runner.invoke(app, RUN).exit_code == 0
    assert cli_runner.invoke(app, RUN).exit_code == 0
    latest = _latest(seeded_config)
    assert latest is not None
    assert latest.pfsense_version is None
    assert latest.config_version == "23.3"
    assert alerts == []
