"""Prometheus metrics as a textfile (services/metrics.py, pfs config metrics)."""

from __future__ import annotations

import stat
import sys
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from typer.testing import CliRunner

from pfsentinel import __version__
from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services import metrics, run_history

T0 = datetime(2026, 12, 1, 2, 0, 0).astimezone()


def _run(device: str, start: datetime, seconds: int, **kw) -> None:
    entry = run_history.begin(device, now=start)
    run_history.finish(entry, now=start + timedelta(seconds=seconds), **kw)


def _samples(text: str) -> dict[str, str]:
    """Sample line (name with labels) -> value."""
    out = {}
    for line in text.splitlines():
        if line and not line.startswith("#"):
            name, value = line.rsplit(" ", 1)
            out[name] = value
    return out


class TestEscaping:
    def test_label_value(self) -> None:
        assert metrics.escape_label('a\\b"c\nd') == 'a\\\\b\\"c\\nd'

    def test_device_name_is_escaped_in_the_output(self) -> None:
        _run('fw "x"\\1', T0, 5, files=1, size_bytes=10)
        text = metrics.render(AppConfig())
        assert 'pfsentinel_last_run_files{device="fw \\"x\\"\\\\1"} 1' in text


class TestRender:
    def test_every_family_has_help_and_type(self) -> None:
        _run("fw1", T0, 5, files=1, size_bytes=10)
        text = metrics.render(AppConfig())
        names = {
            "pfsentinel_info": "gauge",
            "pfsentinel_last_run_timestamp_seconds": "gauge",
            "pfsentinel_last_run_success": "gauge",
            "pfsentinel_last_success_timestamp_seconds": "gauge",
            "pfsentinel_last_run_duration_seconds": "gauge",
            "pfsentinel_last_run_size_bytes": "gauge",
            "pfsentinel_last_run_files": "gauge",
            "pfsentinel_runs_total": "counter",
            "pfsentinel_backups": "gauge",
        }
        for name, kind in names.items():
            assert f"# HELP {name} " in text
            assert f"# TYPE {name} {kind}\n" in text
        assert text.endswith("\n")

    def test_values_of_the_last_run(self) -> None:
        _run("fw1", T0, 30, files=6, size_bytes=4_300_000, run=3)
        later = T0 + timedelta(hours=1)
        _run("fw1", later, 12, files=2, size_bytes=900, problems=["extra failed"])
        s = _samples(metrics.render(AppConfig()))

        end = later + timedelta(seconds=12)
        assert float(s['pfsentinel_last_run_timestamp_seconds{device="fw1"}']) == end.timestamp()
        # partial counts as no success; the last success is the first run
        assert s['pfsentinel_last_run_success{device="fw1"}'] == "0"
        first_end = (T0 + timedelta(seconds=30)).timestamp()
        assert float(s['pfsentinel_last_success_timestamp_seconds{device="fw1"}']) == first_end
        assert float(s['pfsentinel_last_run_duration_seconds{device="fw1"}']) == 12.0
        assert s['pfsentinel_last_run_size_bytes{device="fw1"}'] == "900"
        assert s['pfsentinel_last_run_files{device="fw1"}'] == "2"
        assert s['pfsentinel_runs_total{device="fw1",result="ok"}'] == "1"
        assert s['pfsentinel_runs_total{device="fw1",result="partial"}'] == "1"
        assert s['pfsentinel_runs_total{device="fw1",result="failed"}'] == "0"
        assert s[f'pfsentinel_info{{version="{__version__}"}}'] == "1"

    def test_covers_every_device_in_the_history(self) -> None:
        _run("fw1", T0, 5)
        _run("fw2", T0 + timedelta(minutes=1), 5, error="Connection refused")
        s = _samples(metrics.render(AppConfig()))
        assert s['pfsentinel_last_run_success{device="fw1"}'] == "1"
        assert s['pfsentinel_last_run_success{device="fw2"}'] == "0"
        assert s['pfsentinel_runs_total{device="fw2",result="failed"}'] == "1"
        assert 'pfsentinel_last_success_timestamp_seconds{device="fw2"}' not in s

    def test_an_unfinished_run_is_not_the_last_run(self) -> None:
        _run("fw1", T0, 5)
        run_history.begin("fw1", now=T0 + timedelta(hours=1))
        s = _samples(metrics.render(AppConfig()))
        assert s['pfsentinel_last_run_success{device="fw1"}'] == "1"
        end = (T0 + timedelta(seconds=5)).timestamp()
        assert float(s['pfsentinel_last_run_timestamp_seconds{device="fw1"}']) == end

    def test_backups_counts_the_index_records(self, tmp_path: Path) -> None:
        from pfsentinel.models.backup import BackupIndex
        from pfsentinel.models.device import DeviceConfig
        from pfsentinel.services.retention import RetentionService

        config = AppConfig()
        config.backup_policy.backup_root = tmp_path / "b"
        config.add_device(DeviceConfig(id="fw1", label="fw1", host="192.0.2.1"))
        index = BackupIndex(device_id="fw1")
        index.records = [MagicMock(), MagicMock()]  # only len() is read
        with patch.object(RetentionService, "load_index", return_value=index):
            s = _samples(metrics.render(config, runs=[]))
        assert s['pfsentinel_backups{device="fw1"}'] == "2"

    def test_an_unreadable_index_leaves_the_device_out(self) -> None:
        from pfsentinel.models.device import DeviceConfig
        from pfsentinel.services.retention import RetentionService

        config = AppConfig()
        config.add_device(DeviceConfig(id="fw1", label="fw1", host="192.0.2.1"))
        with patch.object(RetentionService, "load_index", side_effect=OSError("nope")):
            text = metrics.render(config, runs=[])
        assert 'pfsentinel_backups{device="fw1"}' not in text
        assert "# TYPE pfsentinel_backups gauge" in text


class TestWrite:
    def test_writes_and_replaces(self, tmp_path: Path) -> None:
        path = tmp_path / "pfsentinel.prom"
        path.write_text("old\n", encoding="utf-8")
        metrics.write_textfile(path, "new 1\n")
        assert path.read_text(encoding="utf-8") == "new 1\n"
        assert [p.name for p in tmp_path.iterdir()] == ["pfsentinel.prom"]

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX mode bits")
    def test_the_exporter_user_can_read_it(self, tmp_path: Path) -> None:
        path = tmp_path / "pfsentinel.prom"
        metrics.write_textfile(path, "x 1\n")
        assert stat.S_IMODE(path.stat().st_mode) == 0o644

    def test_a_failed_replace_leaves_the_old_file_and_no_temp(self, tmp_path: Path) -> None:
        path = tmp_path / "pfsentinel.prom"
        path.write_text("old\n", encoding="utf-8")
        with (
            patch("pfsentinel.services.metrics.os.replace", side_effect=OSError("busy")),
            pytest.raises(OSError),
        ):
            metrics.write_textfile(path, "new 1\n")
        assert path.read_text(encoding="utf-8") == "old\n"
        assert [p.name for p in tmp_path.iterdir()] == ["pfsentinel.prom"]

    def test_update_never_raises(self, tmp_path: Path) -> None:
        config = AppConfig()
        config.metrics.textfile_path = str(tmp_path / "missing-folder" / "pfsentinel.prom")
        assert metrics.update(config) is False

    def test_update_catches_a_render_error(self, tmp_path: Path) -> None:
        config = AppConfig()
        config.metrics.textfile_path = str(tmp_path / "pfsentinel.prom")
        with patch("pfsentinel.services.metrics.render", side_effect=RuntimeError("bug")):
            assert metrics.update(config) is False

    def test_update_is_a_no_op_when_off(self) -> None:
        assert metrics.update(AppConfig()) is False


class TestOrchestrator:
    def _orchestrator(self, config: AppConfig):
        from pfsentinel.services.orchestrator import BackupOrchestrator

        with (
            patch("pfsentinel.services.orchestrator.BackupService"),
            patch("pfsentinel.services.orchestrator.ExtraBackupService"),
            patch("pfsentinel.services.orchestrator.RetentionService"),
        ):
            return BackupOrchestrator(config, MagicMock())

    def test_a_failed_run_still_writes_the_file(self, tmp_path: Path) -> None:
        config = AppConfig()
        config.metrics.textfile_path = str(tmp_path / "pfsentinel.prom")
        orch = self._orchestrator(config)
        with (
            patch.object(orch, "_run", side_effect=RuntimeError("SSH down")),
            pytest.raises(RuntimeError, match="SSH down"),
        ):
            orch.run("fw1")
        text = (tmp_path / "pfsentinel.prom").read_text(encoding="utf-8")
        assert 'pfsentinel_last_run_success{device="fw1"} 0' in text
        assert 'pfsentinel_runs_total{device="fw1",result="failed"} 1' in text

    def test_a_metrics_error_never_reaches_the_backup(self, tmp_path: Path) -> None:
        config = AppConfig()
        config.metrics.textfile_path = str(tmp_path / "pfsentinel.prom")
        orch = self._orchestrator(config)
        with (
            patch.object(orch, "_run", return_value=[]),
            patch("pfsentinel.services.metrics.render", side_effect=RuntimeError("bug")),
            patch("pfsentinel.services.metrics.write_textfile", side_effect=OSError("denied")),
        ):
            assert orch.run("fw1") == []

    def test_off_writes_nothing(self, tmp_path: Path) -> None:
        orch = self._orchestrator(AppConfig())
        with (
            patch.object(orch, "_run", return_value=[]),
            patch("pfsentinel.services.metrics.update") as update,
        ):
            orch.run("fw1")
        update.assert_not_called()


class TestCli:
    def test_enable_saves_and_writes(
        self, cli_runner: CliRunner, saved_config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "pfsentinel.prom"
        result = cli_runner.invoke(app, ["config", "metrics", "enable", str(target)])
        assert result.exit_code == 0, result.output
        assert AppConfig.load().metrics.textfile_path == str(target.resolve())
        assert "# TYPE pfsentinel_info gauge" in target.read_text(encoding="utf-8")

    def test_enable_needs_a_prom_file(
        self, cli_runner: CliRunner, saved_config: AppConfig, tmp_path: Path
    ) -> None:
        result = cli_runner.invoke(app, ["config", "metrics", "enable", str(tmp_path / "x.txt")])
        assert result.exit_code == 2
        assert AppConfig.load().metrics.textfile_path is None

    def test_enable_in_a_missing_folder_keeps_the_setting_and_exits_1(
        self, cli_runner: CliRunner, saved_config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "nope" / "pfsentinel.prom"
        result = cli_runner.invoke(app, ["config", "metrics", "enable", str(target)])
        assert result.exit_code == 1
        assert "does not exist" in " ".join(result.output.split())
        assert AppConfig.load().metrics.textfile_path == str(target.resolve())

    def test_disable(self, cli_runner: CliRunner, saved_config: AppConfig, tmp_path: Path) -> None:
        saved_config.metrics.textfile_path = str(tmp_path / "pfsentinel.prom")
        saved_config.save()
        result = cli_runner.invoke(app, ["config", "metrics", "disable"])
        assert result.exit_code == 0, result.output
        assert AppConfig.load().metrics.textfile_path is None

    def test_write_without_a_path_fails(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        result = cli_runner.invoke(app, ["config", "metrics", "write"])
        assert result.exit_code == 1

    def test_write_stdout(self, cli_runner: CliRunner, saved_config: AppConfig) -> None:
        result = cli_runner.invoke(app, ["config", "metrics", "write", "--stdout"])
        assert result.exit_code == 0, result.output
        assert result.stdout.startswith("# HELP pfsentinel_info ")

    def test_write_and_status(
        self, cli_runner: CliRunner, saved_config: AppConfig, tmp_path: Path
    ) -> None:
        target = tmp_path / "pfsentinel.prom"
        saved_config.metrics.textfile_path = str(target)
        saved_config.save()
        assert cli_runner.invoke(app, ["config", "metrics", "write"]).exit_code == 0
        assert target.is_file()
        result = cli_runner.invoke(app, ["config", "metrics", "status"])
        assert result.exit_code == 0
        assert "Yes" in result.output
