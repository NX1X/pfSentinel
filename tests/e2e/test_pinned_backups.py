"""E2E: labeled and pinned backups (1.1.0) through the CLI, against the fake SSH server."""

from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services.retention import RetentionService

pytestmark = pytest.mark.e2e


def _records(config: AppConfig):
    root = config.backup_policy.backup_root
    assert root is not None
    return RetentionService(root, config.backup_policy).load_index("home-fw").records


def _run(cli_runner: CliRunner, *extra: str):
    result = cli_runner.invoke(
        app, ["backup", "run", "-d", "home-fw", "--config-only", "--no-notify", *extra]
    )
    assert result.exit_code == 0, result.stdout
    return result


def test_run_with_label_and_pin(cli_runner: CliRunner, seeded_config: AppConfig) -> None:
    result = _run(cli_runner, "--label", "before 2.8 upgrade", "--pin")

    assert "Pinned run #1" in result.stdout
    (record,) = _records(seeded_config)
    assert record.pinned is True
    assert record.description == "before 2.8 upgrade"

    listed = cli_runner.invoke(app, ["backup", "list", "-d", "home-fw", "--json"])
    (row,) = json.loads(listed.stdout)
    assert row["pinned"] is True
    assert row["description"] == "before 2.8 upgrade"

    # The table folds long text in a narrow window, so check single words.
    table = cli_runner.invoke(app, ["backup", "list", "-d", "home-fw"])
    assert "Label" in table.stdout
    assert "pinned" in table.stdout


def test_desc_still_works_as_the_old_name(cli_runner: CliRunner, seeded_config: AppConfig) -> None:
    _run(cli_runner, "--desc", "old flag")

    (record,) = _records(seeded_config)
    assert record.description == "old flag"
    assert record.pinned is False


def test_pin_unpin_and_delete(cli_runner: CliRunner, seeded_config: AppConfig) -> None:
    _run(cli_runner)
    (record,) = _records(seeded_config)

    pinned = cli_runner.invoke(
        app, ["backup", "pin", "--run", "1", "-d", "home-fw", "--label", "x"]
    )
    assert pinned.exit_code == 0, pinned.stdout
    assert _records(seeded_config)[0].pinned is True

    refused = cli_runner.invoke(app, ["backup", "delete", record.filename, "-y"])
    assert refused.exit_code == 1
    assert "pinned" in refused.stderr
    assert len(_records(seeded_config)) == 1

    unpinned = cli_runner.invoke(app, ["backup", "unpin", record.filename])
    assert unpinned.exit_code == 0, unpinned.stdout
    assert _records(seeded_config)[0].pinned is False

    deleted = cli_runner.invoke(app, ["backup", "delete", record.filename, "-y"])
    assert deleted.exit_code == 0, deleted.stdout
    assert _records(seeded_config) == []


def test_pin_needs_a_target(cli_runner: CliRunner, seeded_config: AppConfig) -> None:
    no_target = cli_runner.invoke(app, ["backup", "pin"])
    assert no_target.exit_code == 1
    assert "--run N" in no_target.stderr

    no_device = cli_runner.invoke(app, ["backup", "pin", "--run", "1"])
    assert no_device.exit_code == 1
    assert "-d <device>" in no_device.stderr
