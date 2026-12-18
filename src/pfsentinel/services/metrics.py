"""Prometheus metrics as a text file, for a textfile collector.

node_exporter (Linux) and windows_exporter (Windows) can read ``*.prom``
files from a folder and serve them with their own metrics. When
``metrics.textfile_path`` is set, every ``pfs backup run`` rewrites that
file at the end of each device run. ``pfs config metrics write`` writes it
on demand.

The values come from the run history (services/run_history.py), so the
file covers every device, not only the one that just ran.

Nothing here may stop or fail a backup: ``update`` logs every error and
returns False.
"""

from __future__ import annotations

import contextlib
import os
import sys
import tempfile
from collections.abc import Iterable
from pathlib import Path

from pfsentinel import __version__
from pfsentinel.models.config import AppConfig
from pfsentinel.services import run_history
from pfsentinel.services.run_history import FAILED, OK, PARTIAL, UNFINISHED, RunEntry
from pfsentinel.utils.logging import get_logger

logger = get_logger(__name__)

RESULTS = (OK, PARTIAL, FAILED)
# The textfile collector reads only files that end in .prom.
SUFFIX = ".prom"


def escape_label(value: str) -> str:
    """A label value as the exposition format needs it: \\\\, \\" and \\n escaped."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _escape_help(text: str) -> str:
    return text.replace("\\", "\\\\").replace("\n", "\\n")


def _number(value: float | int) -> str:
    if isinstance(value, bool):
        return "1" if value else "0"
    if isinstance(value, int):
        return str(value)
    return repr(float(value))


def _labels(labels: dict[str, str]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{key}="{escape_label(val)}"' for key, val in labels.items())
    return "{" + inner + "}"


class _Family:
    """One metric name with its HELP, TYPE and samples."""

    def __init__(self, name: str, kind: str, help_text: str) -> None:
        self.name = name
        self.kind = kind
        self.help_text = help_text
        self.samples: list[tuple[dict[str, str], float | int]] = []

    def add(self, value: float | int, **labels: str) -> None:
        self.samples.append((labels, value))

    def lines(self) -> Iterable[str]:
        yield f"# HELP {self.name} {_escape_help(self.help_text)}"
        yield f"# TYPE {self.name} {self.kind}"
        for labels, value in self.samples:
            yield f"{self.name}{_labels(labels)} {_number(value)}"


def _backup_counts(config: AppConfig, devices: Iterable[str]) -> dict[str, int]:
    """Records in each device's backup index. A device whose index cannot be read is left out."""
    from pfsentinel.services.retention import RetentionService

    counts: dict[str, int] = {}
    try:
        retention = RetentionService(config.backup_policy.resolved_root, config.backup_policy)
    except Exception as e:
        logger.debug(f"Metrics: no backup folder: {e}")
        return counts
    for device in devices:
        try:
            counts[device] = len(retention.load_index(device).records)
        except Exception as e:
            logger.debug(f"Metrics: cannot read the backup index of {device}: {e}")
    return counts


def render(config: AppConfig, runs: list[RunEntry] | None = None) -> str:
    """The metrics in the Prometheus text exposition format.

    ``runs`` is the run history, newest first (default: run_history.load()).
    A run without an end (still going, or stopped) does not count as the
    last run. Only result "ok" counts as success; "partial" does not.
    """
    if runs is None:
        runs = run_history.load()
    finished = [r for r in runs if r.result != UNFINISHED and r.ended is not None]
    devices = sorted({r.device for r in runs} | {d.id for d in config.devices})

    info = _Family("pfsentinel_info", "gauge", "pfSentinel version that wrote this file.")
    info.add(1, version=__version__)
    last_ts = _Family(
        "pfsentinel_last_run_timestamp_seconds",
        "gauge",
        "Unix time when the last finished backup run of the device ended.",
    )
    last_ok = _Family(
        "pfsentinel_last_run_success",
        "gauge",
        "1 if the last finished backup run of the device had result ok, else 0 "
        "(partial and failed are 0).",
    )
    success_ts = _Family(
        "pfsentinel_last_success_timestamp_seconds",
        "gauge",
        "Unix time when the last backup run of the device with result ok ended.",
    )
    duration = _Family(
        "pfsentinel_last_run_duration_seconds",
        "gauge",
        "Duration of the last finished backup run of the device.",
    )
    size = _Family(
        "pfsentinel_last_run_size_bytes",
        "gauge",
        "Total size of the files that the last finished backup run of the device saved.",
    )
    files = _Family(
        "pfsentinel_last_run_files",
        "gauge",
        "Number of files that the last finished backup run of the device saved.",
    )
    total = _Family(
        "pfsentinel_runs_total",
        "counter",
        "Finished backup runs in the run history, by result. The history keeps "
        "the newest 1000 to 1500 runs, so the value can drop (a counter reset).",
    )
    backups = _Family(
        "pfsentinel_backups",
        "gauge",
        "Number of backup files in the backup index of the device.",
    )

    for device in devices:
        mine = [r for r in finished if r.device == device]  # newest first
        last = mine[0] if mine else None
        if last is not None and last.ended is not None:
            last_ts.add(last.ended.timestamp(), device=device)
            last_ok.add(1 if last.result == OK else 0, device=device)
            duration.add(last.seconds or 0.0, device=device)
            size.add(last.size_bytes, device=device)
            files.add(last.files, device=device)
            good = next((r for r in mine if r.result == OK), None)
            if good is not None and good.ended is not None:
                success_ts.add(good.ended.timestamp(), device=device)
        for result in RESULTS:
            total.add(sum(1 for r in mine if r.result == result), device=device, result=result)

    for device, count in sorted(_backup_counts(config, devices).items()):
        backups.add(count, device=device)

    families = [info, last_ts, last_ok, success_ts, duration, size, files, total, backups]
    out: list[str] = []
    for family in families:
        out.extend(family.lines())
    return "\n".join(out) + "\n"


def write_textfile(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` in one step. Raises OSError.

    The text goes to a temp file in the same folder (its name does not end
    in .prom, so the collector skips it), then os.replace swaps it in. The
    collector never sees a half file. The folder must exist.
    """
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".pfsentinel-", suffix=".tmp")
    try:
        if sys.platform != "win32":
            # The exporter runs as another user: it must read the file.
            os.fchmod(fd, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def textfile_path(config: AppConfig) -> Path | None:
    raw = config.metrics.textfile_path
    return Path(raw).expanduser() if raw else None


def update(config: AppConfig) -> bool:
    """Rewrite the metrics file if one is set. Never raises; True when written."""
    try:
        path = textfile_path(config)
        if path is None:
            return False
        write_textfile(path, render(config))
        return True
    except Exception as e:
        logger.warning(f"Could not write the Prometheus metrics file: {e}")
        return False
