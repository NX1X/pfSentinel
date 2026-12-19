"""Readable change reports between two config backups (Markdown and HTML).

A config backup comes from a device pfSentinel does not control, so every
value taken from it is untrusted text. The HTML report escapes every value
with ``html.escape`` and carries no scripts and no external resources. The
Markdown report escapes inline values and puts the diff in a code fence that
is longer than any backtick run inside it.

The reports contain the raw diff, which may include password hashes and
private keys. They are not redacted.
"""

from __future__ import annotations

import html
import os
import re
import sys
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path

from pfsentinel.models.backup import BackupRecord, ChangeCategory
from pfsentinel.services.diff import DiffService, unified_diff
from pfsentinel.utils import xml_parser
from pfsentinel.utils.permissions import restrict_to_owner

SECRETS_WARNING = (
    "Warning: this report may contain secrets from the config, "
    "such as password hashes and private keys. Store and share it with care."
)

# The sections DiffService.compare() tracks, in report order.
TRACKED: list[ChangeCategory] = [
    ChangeCategory.INTERFACES,
    ChangeCategory.FIREWALL,
    ChangeCategory.USERS,
    ChangeCategory.SYSTEM,
    ChangeCategory.PACKAGES,
    ChangeCategory.DHCP,
    ChangeCategory.VPN,
    ChangeCategory.ROUTES,
    ChangeCategory.DNS,
]


class ReportFormat(StrEnum):
    TEXT = "text"
    MD = "md"
    HTML = "html"


class DiffReportError(Exception):
    """A backup could not be read for the report."""


@dataclass
class DiffReport:
    """Everything a report shows. ``record_a`` is the "from" side."""

    title: str
    record_a: BackupRecord
    record_b: BackupRecord
    diff: str
    # None when a config could not be parsed: the section summary is unknown.
    changes: list[ChangeCategory] | None
    details: dict[ChangeCategory, list[str]] = field(default_factory=dict)


def _added_removed(label: str, old: list[str], new: list[str]) -> list[str]:
    lines = [f"{label} added: {name}" for name in sorted(set(new) - set(old))]
    lines += [f"{label} removed: {name}" for name in sorted(set(old) - set(new))]
    return lines


def _details(xml_a: str, xml_b: str) -> dict[ChangeCategory, list[str]]:
    """Easy per-section facts: names added or removed, rule counts."""
    out: dict[ChangeCategory, list[str]] = {}
    users = _added_removed("User", xml_parser.list_users(xml_a), xml_parser.list_users(xml_b))
    if users:
        out[ChangeCategory.USERS] = users
    pkgs = _added_removed(
        "Package", xml_parser.list_packages(xml_a), xml_parser.list_packages(xml_b)
    )
    if pkgs:
        out[ChangeCategory.PACKAGES] = pkgs
    ifaces = _added_removed(
        "Interface", xml_parser.list_interfaces(xml_a), xml_parser.list_interfaces(xml_b)
    )
    if ifaces:
        out[ChangeCategory.INTERFACES] = ifaces
    rules_a, rules_b = xml_parser.count_rules(xml_a), xml_parser.count_rules(xml_b)
    if rules_a != rules_b:
        out[ChangeCategory.FIREWALL] = [f"Firewall rules: {rules_a} before, {rules_b} after"]
    return out


def build_report_from_xml(
    title: str, record_a: BackupRecord, record_b: BackupRecord, xml_a: str, xml_b: str
) -> DiffReport:
    """Build a report from two config texts (``xml_a`` is the "from" side)."""
    diff = unified_diff(xml_a, xml_b, record_a.filename, record_b.filename)
    try:
        xml_parser.validate_xml(xml_a)
        xml_parser.validate_xml(xml_b)
    except xml_parser.PfSenseXMLError:
        return DiffReport(title, record_a, record_b, diff, changes=None)
    # compare() takes (current, last): the newer side first.
    changes = DiffService(Path()).compare(xml_b, xml_a)
    if changes == [ChangeCategory.MINOR]:
        changes = []
    return DiffReport(title, record_a, record_b, diff, changes, _details(xml_a, xml_b))


def build_report(
    diff_svc: DiffService, title: str, record_a: BackupRecord, record_b: BackupRecord
) -> DiffReport:
    """Read both backups and build the report. Raises DiffReportError."""
    texts = []
    for record in (record_a, record_b):
        xml = diff_svc.record_xml(record)
        if xml is None:
            raise DiffReportError(f"Could not read backup {record.filename}")
        texts.append(xml)
    return build_report_from_xml(title, record_a, record_b, texts[0], texts[1])


def _when(record: BackupRecord) -> str:
    return record.created_at.strftime("%Y-%m-%d %H:%M:%S")


def _run(record: BackupRecord) -> str:
    return f"#{record.run_number}" if record.run_number is not None else "-"


def _status_rows(report: DiffReport) -> list[tuple[str, str, list[str]]]:
    """(section, Changed/Same, details) for every tracked section."""
    changes = report.changes or []
    return [
        (cat.value, "Changed" if cat in changes else "Same", report.details.get(cat, []))
        for cat in TRACKED
    ]


# --- Markdown -------------------------------------------------------------

_MD_ENTITIES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;"}
_MD_INLINE = set("\\`*_[]()|~!")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def md_escape(text: str) -> str:
    """Make untrusted text inert in Markdown: no markup, no HTML, one line.

    ``& < > "`` become entities, the other inline markup characters get a
    backslash (valid in CommonMark), and control characters become spaces.
    A value never starts a line in the report, so block markup (``#``,
    ``-``, ``1.``) cannot start either.
    """
    out = []
    for ch in _CONTROL.sub(" ", text):
        if ch in _MD_ENTITIES:
            out.append(_MD_ENTITIES[ch])
        elif ch in _MD_INLINE:
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def md_fence(content: str) -> str:
    """A backtick fence longer than any backtick run in ``content``."""
    longest = max((len(m) for m in re.findall(r"`+", content)), default=0)
    return "`" * max(3, longest + 1)


def render_markdown(report: DiffReport) -> str:
    a, b = report.record_a, report.record_b
    e = md_escape
    lines = [
        f"# {e(report.title)}",
        "",
        f"> **{e(SECRETS_WARNING)}**",
        "",
        f"- Device: {e(a.device_id)}" + (f" ({e(a.device_hostname)})" if a.device_hostname else ""),
        f"- From: {e(a.filename)}, {e(_when(a))}, run {e(_run(a))}",
        f"- To: {e(b.filename)}, {e(_when(b))}, run {e(_run(b))}",
        "",
        "## Summary",
        "",
    ]
    if report.changes is None:
        lines.append("Could not parse one of the configs, so no section summary is available.")
    else:
        if not report.changes:
            lines += ["No tracked section changed.", ""]
        lines += ["| Section | Status | Details |", "| --- | --- | --- |"]
        for section, status, details in _status_rows(report):
            lines.append(f"| {e(section)} | {status} | {'<br>'.join(e(d) for d in details)} |")
    changed_items = [(cat, d) for cat in TRACKED for d in report.details.get(cat, [])]
    if changed_items:
        lines += ["", "## What changed", ""]
        lines += [f"- {e(cat.value)}: {e(d)}" for cat, d in changed_items]
    lines += ["", "## Full diff", ""]
    if report.diff:
        body = report.diff if report.diff.endswith("\n") else report.diff + "\n"
        fence = md_fence(body)
        lines += [f"{fence}diff", body.rstrip("\n"), fence]
    else:
        lines.append("The two configs are the same.")
    return "\n".join(lines) + "\n"


# --- HTML -----------------------------------------------------------------

_CSS = """
body{font-family:system-ui,sans-serif;margin:2rem;color:#1b1f24;background:#fff;line-height:1.4}
h1{font-size:1.5rem}h2{font-size:1.2rem;margin-top:2rem}
.warn{border:1px solid #b35900;background:#fff4e5;padding:.6rem .8rem;font-weight:600}
table{border-collapse:collapse}th,td{border:1px solid #c8ccd1;padding:.3rem .6rem;
text-align:left;vertical-align:top}
.changed{color:#9a3412;font-weight:600}
pre{background:#f6f8fa;border:1px solid #c8ccd1;padding:.8rem;white-space:pre-wrap;
overflow-wrap:anywhere;font-size:.85rem}
.add{color:#116329;background:#dafbe1}.del{color:#82071e;background:#ffebe9}
.hunk{color:#0550ae}
"""


def _diff_line_class(line: str) -> str:
    if line.startswith(("+++", "---")):
        return "hunk"
    if line.startswith("@@"):
        return "hunk"
    if line.startswith("+"):
        return "add"
    if line.startswith("-"):
        return "del"
    return ""


def render_html(report: DiffReport) -> str:
    a, b = report.record_a, report.record_b

    def e(text: str) -> str:
        return html.escape(text, quote=True)

    device = e(a.device_id) + (f" ({e(a.device_hostname)})" if a.device_hostname else "")
    parts = [
        "<!DOCTYPE html>",
        '<html lang="en">',
        "<head>",
        '<meta charset="utf-8">',
        # Defense in depth: the page may load nothing and run nothing.
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'\">",
        f"<title>{e(report.title)}: {e(a.device_id)}</title>",
        f"<style>{_CSS}</style>",
        "</head>",
        "<body>",
        f"<h1>{e(report.title)}</h1>",
        f'<p class="warn">{e(SECRETS_WARNING)}</p>',
        "<ul>",
        f"<li>Device: {device}</li>",
        f"<li>From: {e(a.filename)}, {e(_when(a))}, run {e(_run(a))}</li>",
        f"<li>To: {e(b.filename)}, {e(_when(b))}, run {e(_run(b))}</li>",
        "</ul>",
        "<h2>Summary</h2>",
    ]
    if report.changes is None:
        parts.append(
            "<p>Could not parse one of the configs, so no section summary is available.</p>"
        )
    else:
        if not report.changes:
            parts.append("<p>No tracked section changed.</p>")
        parts.append("<table><tr><th>Section</th><th>Status</th><th>Details</th></tr>")
        for section, status, details in _status_rows(report):
            cls = ' class="changed"' if status == "Changed" else ""
            parts.append(
                f"<tr><td>{e(section)}</td><td{cls}>{status}</td>"
                f"<td>{'<br>'.join(e(d) for d in details)}</td></tr>"
            )
        parts.append("</table>")
    changed_items = [(cat, d) for cat in TRACKED for d in report.details.get(cat, [])]
    if changed_items:
        parts += ["<h2>What changed</h2>", "<ul>"]
        parts += [f"<li>{e(cat.value)}: {e(d)}</li>" for cat, d in changed_items]
        parts.append("</ul>")
    parts.append("<h2>Full diff</h2>")
    if report.diff:
        rows = []
        for line in report.diff.splitlines():
            cls = _diff_line_class(line)
            rows.append(f'<span class="{cls}">{e(line)}</span>' if cls else e(line))
        parts.append("<pre>" + "\n".join(rows) + "</pre>")
    else:
        parts.append("<p>The two configs are the same.</p>")
    parts += ["</body>", "</html>"]
    return "\n".join(parts) + "\n"


def render(report: DiffReport, fmt: ReportFormat) -> str:
    """The report as text in ``fmt``. TEXT is the plain unified diff."""
    if fmt == ReportFormat.MD:
        return render_markdown(report)
    if fmt == ReportFormat.HTML:
        return render_html(report)
    return report.diff


def write_report(path: Path, text: str, force: bool = False) -> None:
    """Write a report readable by the owner only.

    Raises FileExistsError when ``path`` exists and ``force`` is False.
    """
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0)
    flags |= os.O_TRUNC if force else os.O_EXCL
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as f:
        if sys.platform != "win32":
            os.fchmod(f.fileno(), 0o600)  # an overwritten file keeps its old mode
        f.write(text.encode("utf-8"))
    restrict_to_owner(path)
