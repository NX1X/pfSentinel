"""Backup record and index models."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, Field, field_validator


class ChangeCategory(StrEnum):
    INTERFACES = "interfaces"
    FIREWALL = "firewall"
    USERS = "users"
    SYSTEM = "system"
    PACKAGES = "packages"
    DHCP = "dhcp"
    VPN = "vpn"
    ROUTES = "routes"
    DNS = "dns"
    INITIAL = "initial"
    MINOR = "minor"


class BackupType(StrEnum):
    CONFIG = "config"
    RRD = "rrd"
    PACKAGE_CONFIGS = "pkg"
    DHCP_LEASES = "dhcp"
    ALIASES = "aliases"
    CERTIFICATES = "certs"
    LOGS = "logs"
    ZFS_SNAPSHOT = "zfs"
    FS_ARCHIVE = "archive"


def human_size(size_bytes: int) -> str:
    """A byte count as text: 289.1 KB, 3.0 MB."""
    size = float(size_bytes)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024:
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{size:.1f} TB"


class BackupRecord(BaseModel):
    """Persisted metadata for one backup file."""

    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    device_id: str
    filename: str
    relative_path: str  # e.g. "2025/07/06/filename.xml.gz"

    @field_validator("relative_path")
    @classmethod
    def relative_path_safe(cls, v: str) -> str:
        """Reject path traversal attempts, absolute paths, and encoded tricks."""
        normalized = v.replace("\\", "/")
        parts = normalized.split("/")
        if ".." in parts:
            raise ValueError(f"relative_path must not contain '..': {v}")
        if "." in parts:
            raise ValueError(f"relative_path must not contain bare '.': {v}")
        if normalized.startswith("/"):
            raise ValueError(f"relative_path must not be absolute: {v}")
        if "%2e" in normalized.lower() or "%2f" in normalized.lower():
            raise ValueError(f"relative_path must not contain encoded traversal: {v}")
        return v

    created_at: datetime = Field(default_factory=datetime.now)
    size_bytes: int = 0
    sha256: str = ""
    connection_method: str = "ssh"
    pfsense_version: str | None = None
    # The config format version, <pfsense><version> (1.1.0), for example "23.3".
    config_version: str | None = None
    device_hostname: str | None = None
    changes: list[ChangeCategory] = Field(default_factory=list)
    compressed: bool = False
    sequence: int = 1
    verified: bool = False
    description: str | None = None
    backup_type: BackupType = BackupType.CONFIG
    source_paths: list[str] = Field(default_factory=list)
    zfs_snapshot_name: str | None = None
    zfs_incremental: bool = False
    zfs_base_snapshot: str | None = None
    # The run this file belongs to (0.3.0 and later). All files of one run
    # share a folder: <device>/YYYY/MM/DD/<HHMMSS>_#NNN/.
    run_number: int | None = None
    # Encrypted at rest (filename ends in .enc); see services/backup_crypto.py.
    encrypted: bool = False
    # Config only: security-relevant changes since the previous config, and
    # the result of the restore check (services/config_checks.py).
    risky_changes: list[str] = Field(default_factory=list)
    restore_check: str | None = None
    # Pinned (1.1.0): retention never deletes it, and `pfs backup delete`
    # refuses it until `pfs backup unpin`. All files of one run share the flag.
    pinned: bool = False
    # Config only (1.1.0): sections that differ from the device's baseline
    # (`pfs backup baseline set`). None when the device had no baseline.
    baseline_changes: list[ChangeCategory] | None = None

    @property
    def size_human(self) -> str:
        """Human-readable file size."""
        return human_size(self.size_bytes)

    @property
    def changes_label(self) -> str:
        """Short label of changes for display.

        Only config backups are compared with the previous run, so an extra
        (rrd, pkg, ...) has no changes to show.
        """
        if not self.changes:
            return "unknown" if self.backup_type == BackupType.CONFIG else "-"
        return "+".join(c.value for c in self.changes[:3])

    @property
    def type_label(self) -> str:
        """Short display label for the backup type."""
        return self.backup_type.value


class BackupRun(BaseModel):
    """One backup run of a device. Every file of the run shares one folder.

    The number counts the device's runs and never resets, so "run #142"
    names one run on its own.
    """

    device_id: str
    number: int
    started_at: datetime

    @property
    def folder(self) -> str:
        """Relative folder of this run, e.g. '2026/11/20/085016_#142'."""
        t = self.started_at
        return f"{t.year}/{t.month:02d}/{t.day:02d}/{t:%H%M%S}_#{self.number:03d}"

    def relative_path(self, filename: str) -> str:
        return f"{self.folder}/{filename}"


class BackupIndexError(Exception):
    """A device's backup_index.json exists but cannot be read or used.

    The message names the device, the file and a short reason, never the
    file content.
    """

    def __init__(self, device_id: str, path: Path, reason: str) -> None:
        self.device_id = device_id
        self.path = path
        self.reason = reason
        super().__init__(
            f"Backup index of device '{device_id}' cannot be read: {path} ({reason}). "
            f"pfSentinel did not change it. Fix the file, or rebuild it from the "
            f"backup files: pfs backup reindex -d {device_id}"
        )


class BackupIndex(BaseModel):
    """Root of the backup_index.json per device."""

    device_id: str
    schema_version: int = 3
    # Highest run number handed out so far; see BackupRun.
    last_run_number: int = 0
    # relative_path of the config backup marked "known good" (1.1.0), or None.
    baseline: str | None = None
    records: list[BackupRecord] = Field(default_factory=list)

    @classmethod
    def migrate(cls, data: dict) -> dict:
        """Migrate older schema versions to current."""
        version = data.get("schema_version", 1)
        if version < 2:
            for record in data.get("records", []):
                if "backup_type" not in record:
                    record["backup_type"] = "config"
                if "source_paths" not in record:
                    record["source_paths"] = []
            data["schema_version"] = 2
        if version < 3:
            # Before 0.3.0 the sequence restarted every day, and the files of
            # one run shared its date and sequence. Count those runs, so new
            # run numbers continue after them. Old files keep their paths.
            runs = {
                (str(r.get("created_at", ""))[:10], r.get("sequence", 1))
                for r in data.get("records", [])
            }
            data["last_run_number"] = max(int(data.get("last_run_number", 0)), len(runs))
            data["schema_version"] = 3
        return data

    def add(self, record: BackupRecord) -> None:
        self.records.append(record)

    def remove(self, record_id: str) -> bool:
        original = len(self.records)
        self.records = [r for r in self.records if r.id != record_id]
        return len(self.records) < original

    def get(self, record_id: str) -> BackupRecord | None:
        for r in self.records:
            if r.id == record_id:
                return r
        return None

    def sorted_by_date(self, newest_first: bool = True) -> list[BackupRecord]:
        return sorted(self.records, key=lambda r: r.created_at, reverse=newest_first)

    def sorted_by_type(
        self, backup_type: BackupType, newest_first: bool = True
    ) -> list[BackupRecord]:
        """Return records of a specific type, sorted by date."""
        typed = [r for r in self.records if r.backup_type == backup_type]
        return sorted(typed, key=lambda r: r.created_at, reverse=newest_first)

    def latest(self, backup_type: BackupType | None = None) -> BackupRecord | None:
        if backup_type:
            records = self.sorted_by_type(backup_type)
        else:
            records = self.sorted_by_date()
        return records[0] if records else None

    def count_today(self, device_id: str) -> int:
        today = datetime.now().date()
        return sum(
            1 for r in self.records if r.created_at.date() == today and r.device_id == device_id
        )
