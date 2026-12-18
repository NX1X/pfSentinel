"""Tests for BackupService — secure wipe, verify, delete, restore."""

from __future__ import annotations

import gzip
import os
import sys
import tarfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pfsentinel.models.backup import BackupRecord, BackupType, ChangeCategory
from pfsentinel.models.config import AppConfig, BackupPolicy
from pfsentinel.models.device import DeviceConfig
from pfsentinel.services.backup import BackupError, BackupService, _secure_wipe
from pfsentinel.services.credentials import CredentialService


def _make_config(tmp_path: Path) -> AppConfig:
    return AppConfig(
        devices=[DeviceConfig(id="fw1", label="FW", host="10.0.0.1")],
        backup_policy=BackupPolicy(backup_root=tmp_path / "backups"),
    )


def _make_record(device_id="fw1", **overrides):
    defaults = {
        "device_id": device_id,
        "filename": "backup.xml.gz",
        "relative_path": "2025/03/05/backup.xml.gz",
        "sha256": "",
        "changes": [ChangeCategory.MINOR],
        "backup_type": BackupType.CONFIG,
    }
    defaults.update(overrides)
    return BackupRecord(**defaults)


class TestSecureWipe:
    def test_overwrites_file(self, tmp_path: Path):
        f = tmp_path / "secret.txt"
        f.write_text("sensitive data")
        original_size = f.stat().st_size
        _secure_wipe(f)
        # File should still exist but content overwritten
        assert f.exists()
        content = f.read_bytes()
        assert content == b"\x00" * original_size

    def test_nonexistent_file_no_crash(self, tmp_path: Path):
        f = tmp_path / "missing.txt"
        _secure_wipe(f)  # should not raise


class TestVerifyBackup:
    def test_file_not_found_raises(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        record = _make_record(relative_path="2025/03/05/missing.xml")
        with pytest.raises(BackupError, match="not found"):
            svc.verify_backup(record)

    def test_checksum_mismatch_raises(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "backup.xml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text("<pfsense><system/></pfsense>")
        record = _make_record(
            relative_path="2025/03/05/backup.xml",
            sha256="wrong_hash",
        )
        with pytest.raises(BackupError, match="Checksum mismatch"):
            svc.verify_backup(record)

    def test_valid_config_passes(self, tmp_path: Path, sample_xml: str):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "backup.xml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(sample_xml)

        from pfsentinel.utils.checksum import sha256_file

        record = _make_record(
            relative_path="2025/03/05/backup.xml",
            sha256=sha256_file(dest),
        )
        assert svc.verify_backup(record) is True

    def test_tar_type_calls_verify_tar(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())

        # Create a valid tar.gz
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "rrd.tar.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dummy = tmp_path / "dummy.txt"
        dummy.write_text("data")
        with tarfile.open(dest, "w:gz") as tar:
            tar.add(str(dummy), arcname="dummy.txt")

        from pfsentinel.utils.checksum import sha256_file

        record = _make_record(
            relative_path="2025/03/05/rrd.tar.gz",
            sha256=sha256_file(dest),
            backup_type=BackupType.RRD,
            compressed=True,
        )
        assert svc.verify_backup(record) is True


class TestDeleteBackup:
    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need admin")
    def test_symlink_refuses(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())

        real_file = tmp_path / "real.txt"
        real_file.write_text("data")
        link_dir = tmp_path / "backups" / "fw1" / "2025" / "03" / "05"
        link_dir.mkdir(parents=True, exist_ok=True)
        link = link_dir / "backup.xml"
        link.symlink_to(real_file)

        record = _make_record(relative_path="2025/03/05/backup.xml")

        with (
            patch.object(svc._retention(), "load_index") as mock_load,
            patch.object(svc._retention(), "save_index"),
            pytest.raises(BackupError, match="symlink"),
        ):
            mock_load.return_value = MagicMock()
            svc.delete_backup(record)


class TestRestoreBackup:
    def test_source_not_found_raises(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        record = _make_record(relative_path="2025/03/05/missing.xml")
        with pytest.raises(BackupError, match="not found"):
            svc.restore_backup(record, tmp_path / "restored")

    def test_decompress_on_restore(self, tmp_path: Path, sample_xml: str):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())

        # Create compressed backup
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "backup.xml.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gzip.compress(sample_xml.encode("utf-8")))

        record = _make_record(
            relative_path="2025/03/05/backup.xml.gz",
            compressed=True,
        )
        output_dir = tmp_path / "restored"
        output_dir.mkdir()
        result = svc.restore_backup(record, output_dir)
        assert result.exists()
        assert "<pfsense" in result.read_text(encoding="utf-8")

    def test_large_file_is_streamed_not_read_whole(self, tmp_path: Path):
        """A ZFS stream can be several GB: restore must not read it in one go."""
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        payload = os.urandom(3 * 1024 * 1024)
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "snap.zfs.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gzip.compress(payload, compresslevel=1))
        record = _make_record(relative_path="2025/03/05/snap.zfs.gz", compressed=True)

        with patch.object(svc._crypto, "read_bytes", side_effect=AssertionError("read whole")):
            result = svc.restore_backup(record, tmp_path / "snap.zfs")

        assert result.read_bytes() == payload

    def test_a_broken_file_leaves_no_partial_copy(self, tmp_path: Path):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "cut.xml.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gzip.compress(b"<pfsense>" * 50_000)[:-200])  # cut short
        record = _make_record(relative_path="2025/03/05/cut.xml.gz", compressed=True)
        target = tmp_path / "cut.xml"

        target.write_text("keep me")

        with pytest.raises(EOFError):
            svc.restore_backup(record, target)

        assert target.read_text() == "keep me"  # an existing file stays as it was
        assert not list(tmp_path.glob(".*.part"))

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
    def test_plain_copy_is_owner_only(self, tmp_path: Path, sample_xml: str):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "backup.xml.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gzip.compress(sample_xml.encode("utf-8")))
        record = _make_record(relative_path="2025/03/05/backup.xml.gz", compressed=True)

        result = svc.restore_backup(record, tmp_path / "plain.xml")

        assert result.stat().st_mode & 0o777 == 0o600

    @pytest.mark.skipif(sys.platform == "win32", reason="symlinks need admin on Windows")
    def test_a_symlink_target_is_refused(self, tmp_path: Path, sample_xml: str):
        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        dest = tmp_path / "backups" / "fw1" / "2025" / "03" / "05" / "backup.xml.gz"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(gzip.compress(sample_xml.encode("utf-8")))
        record = _make_record(relative_path="2025/03/05/backup.xml.gz", compressed=True)
        elsewhere = tmp_path / "elsewhere.xml"
        link = tmp_path / "link.xml"
        link.symlink_to(elsewhere)

        with pytest.raises(BackupError, match="symlink"):
            svc.restore_backup(record, link)

        assert not elsewhere.exists()


class TestPinned:
    """set_pinned() pins a whole run; delete_backup() refuses a pinned file."""

    def _service_with_run(self, tmp_path: Path):
        from pfsentinel.models.backup import BackupIndex

        config = _make_config(tmp_path)
        svc = BackupService(config, CredentialService())
        retention = svc._retention()
        index = BackupIndex(device_id="fw1")
        for name, run, kind in [
            ("cfg-7.xml.gz", 7, BackupType.CONFIG),
            ("rrd-7.tar.gz", 7, BackupType.RRD),
            ("cfg-8.xml.gz", 8, BackupType.CONFIG),
        ]:
            path = f"2026/12/18/run{run}/{name}"
            index.add(
                _make_record(filename=name, relative_path=path, run_number=run, backup_type=kind)
            )
            file = tmp_path / "backups" / "fw1" / path
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(b"x")
        retention.save_index(index)
        return svc, retention

    def test_pin_marks_every_file_of_the_run_and_sets_the_label(self, tmp_path: Path):
        svc, retention = self._service_with_run(tmp_path)
        record = next(r for r in svc.list_backups("fw1") if r.filename == "rrd-7.tar.gz")

        changed = svc.set_pinned(record, True, "before upgrade")

        assert sorted(r.filename for r in changed) == ["cfg-7.xml.gz", "rrd-7.tar.gz"]
        saved = {r.filename: r for r in retention.load_index("fw1").records}
        assert saved["cfg-7.xml.gz"].pinned and saved["rrd-7.tar.gz"].pinned
        assert saved["cfg-7.xml.gz"].description == "before upgrade"
        assert not saved["cfg-8.xml.gz"].pinned

    def test_unpin_keeps_the_label(self, tmp_path: Path):
        svc, retention = self._service_with_run(tmp_path)
        record = next(r for r in svc.list_backups("fw1") if r.filename == "cfg-7.xml.gz")
        svc.set_pinned(record, True, "keep me")

        svc.set_pinned(record, False)

        saved = {r.filename: r for r in retention.load_index("fw1").records}
        assert not saved["cfg-7.xml.gz"].pinned
        assert saved["cfg-7.xml.gz"].description == "keep me"

    def test_delete_refuses_a_pinned_backup(self, tmp_path: Path):
        svc, retention = self._service_with_run(tmp_path)
        record = next(r for r in svc.list_backups("fw1") if r.filename == "cfg-7.xml.gz")
        svc.set_pinned(record, True)

        with pytest.raises(BackupError, match="pinned"):
            svc.delete_backup(record)

        assert (tmp_path / "backups" / "fw1" / record.relative_path).exists()
        assert len(retention.load_index("fw1").records) == 3


class TestNewDrift:
    def test_only_sections_not_reported_before(self):
        from pfsentinel.services.backup import _new_drift

        prev = _make_record(baseline_changes=[ChangeCategory.FIREWALL])
        assert _new_drift([ChangeCategory.FIREWALL], prev) == []
        assert _new_drift([ChangeCategory.FIREWALL, ChangeCategory.USERS], prev) == [
            ChangeCategory.USERS
        ]

    def test_no_baseline_or_no_drift(self):
        from pfsentinel.services.backup import _new_drift

        assert _new_drift(None, None) == []
        assert _new_drift([], None) == []
        assert _new_drift([ChangeCategory.DHCP], None) == [ChangeCategory.DHCP]


class TestVersionChanges:
    def test_release_and_config_version(self):
        from pfsentinel.services.backup import version_changes

        before = _make_record(pfsense_version="2.7.2-RELEASE", config_version="23.3")
        after = _make_record(pfsense_version="2.8.0-RELEASE", config_version="24.0")
        assert version_changes(before, after) == [
            "pfSense release: 2.7.2-RELEASE -> 2.8.0-RELEASE",
            "Config version: 23.3 -> 24.0",
        ]

    def test_unknown_on_one_side_is_not_an_update(self):
        from pfsentinel.services.backup import version_changes

        ssh = _make_record(pfsense_version="2.7.2-RELEASE", config_version="23.3")
        https = _make_record(pfsense_version=None, config_version="23.3")
        assert version_changes(ssh, https) == []
        assert version_changes(https, ssh) == []
        assert version_changes(None, ssh) == []


class TestReadRelease:
    def _connector(self, data=None, error=None):
        conn = MagicMock()
        if error:
            conn.read_file.side_effect = error
        else:
            conn.read_file.return_value = data
        return conn

    def test_first_line(self):
        from pfsentinel.services.connection import _read_release

        assert _read_release(self._connector(b"2.7.2-RELEASE\n")) == "2.7.2-RELEASE"

    def test_unreadable_or_odd_content_is_none(self):
        from pfsentinel.services.connection import _read_release

        assert _read_release(self._connector(error=OSError("no such file"))) is None
        assert _read_release(self._connector(b"")) is None
        assert _read_release(self._connector(b"x" * 100)) is None
        assert _read_release(self._connector(b"2.7\x1b[31m")) is None
