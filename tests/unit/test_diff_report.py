"""Tests for the Markdown and HTML change reports (services/diff_report.py)."""

from __future__ import annotations

import re
import sys
from datetime import datetime
from pathlib import Path

import pytest

from pfsentinel.models.backup import BackupRecord, ChangeCategory
from pfsentinel.services import diff_report
from pfsentinel.services.diff import DiffService
from pfsentinel.services.diff_report import (
    SECRETS_WARNING,
    DiffReportError,
    ReportFormat,
    build_report,
    build_report_from_xml,
    md_escape,
    md_fence,
    render,
    render_html,
    render_markdown,
    write_report,
)

OLD = """<?xml version="1.0"?>
<pfsense>
  <system>
    <hostname>fw</hostname>
    <user><name>admin</name><uid>0</uid></user>
  </system>
  <interfaces><wan><if>em0</if></wan></interfaces>
  <filter><rule><descr>LAN out</descr></rule></filter>
  <installedpackages><package><name>pfBlockerNG</name></package></installedpackages>
</pfsense>
"""

HOSTILE = "<script>alert(1)</script> & ```bad``` | *x*"
NEW = (
    OLD.replace(
        "</system>",
        f"<user><name>{HOSTILE.replace('&', '&amp;').replace('<', '&lt;')}</name>"
        "<uid>2000</uid></user></system>",
    )
    .replace("<package><name>pfBlockerNG</name></package>", "<package><name>acme</name></package>")
    .replace("</filter>", "<rule><descr>Block SSH</descr></rule></filter>")
)


def _rec(name: str, run: int | None, day: int) -> BackupRecord:
    return BackupRecord(
        device_id="home-fw",
        filename=name,
        relative_path=f"2026/12/{day:02d}/{name}",
        created_at=datetime(2026, 12, day, 10, 0, 0),
        run_number=run,
        device_hostname="fw.home",
    )


A = _rec("config-a.xml", 1, 1)
B = _rec("config-b.xml", 2, 2)


def _report(old: str = OLD, new: str = NEW):
    return build_report_from_xml("Config changes", A, B, old, new)


class TestBuild:
    def test_summary_lists_changed_sections(self) -> None:
        report = _report()
        assert report.changes is not None
        assert ChangeCategory.USERS in report.changes
        assert ChangeCategory.PACKAGES in report.changes
        assert ChangeCategory.FIREWALL in report.changes
        assert ChangeCategory.INTERFACES not in report.changes

    def test_details_name_added_and_removed(self) -> None:
        details = _report().details
        assert details[ChangeCategory.USERS] == [f"User added: {HOSTILE}"]
        assert details[ChangeCategory.PACKAGES] == [
            "Package added: acme",
            "Package removed: pfBlockerNG",
        ]
        assert details[ChangeCategory.FIREWALL] == ["Firewall rules: 1 before, 2 after"]

    def test_same_configs(self) -> None:
        report = _report(OLD, OLD)
        assert report.changes == []
        assert report.diff == ""
        assert "No tracked section changed." in render_markdown(report)
        assert "The two configs are the same." in render_html(report)

    def test_unparsable_config_still_has_the_diff(self) -> None:
        report = _report(OLD, "<not-pfsense/>")
        assert report.changes is None
        assert "Could not parse" in render_markdown(report)
        assert "<not-pfsense/>" in report.diff

    def test_build_report_reads_files(self, tmp_path: Path) -> None:
        for rec, xml in ((A, OLD), (B, NEW)):
            path = tmp_path / rec.device_id / rec.relative_path
            path.parent.mkdir(parents=True)
            path.write_text(xml, encoding="utf-8")
        report = build_report(DiffService(tmp_path), "T", A, B)
        assert "Block SSH" in report.diff

    def test_build_report_missing_file(self, tmp_path: Path) -> None:
        with pytest.raises(DiffReportError, match="config-a.xml"):
            build_report(DiffService(tmp_path), "T", A, B)


class TestMarkdown:
    def test_header_and_warning(self) -> None:
        md = render_markdown(_report())
        assert md.startswith("# Config changes\n")
        assert SECRETS_WARNING.split(",")[0] in md
        assert "home-fw (fw.home)" in md
        assert "config-a.xml, 2026-12-01 10:00:00, run #1" in md
        assert "config-b.xml, 2026-12-02 10:00:00, run #2" in md

    def test_summary_table(self) -> None:
        md = render_markdown(_report())
        assert "| Section | Status | Details |" in md
        assert "| packages | Changed | Package added: acme<br>Package removed: pfBlockerNG |" in md
        assert "| interfaces | Same |  |" in md

    def test_config_values_are_escaped_outside_the_fence(self) -> None:
        md = render_markdown(_report())
        outside = md.split("## Full diff")[0]
        assert "<script>" not in outside
        assert "&lt;script&gt;" in outside
        assert "&amp;" in outside
        assert "\\`\\`\\`bad" in outside
        assert "\\|" in outside
        assert "\\*x\\*" in outside

    def test_fence_is_longer_than_any_backtick_run(self) -> None:
        md = render_markdown(_report(OLD, NEW.replace("acme", "``````six")))
        fences = re.findall(r"^(`{3,})diff$", md, flags=re.MULTILINE)
        assert fences == ["`" * 7]
        assert md.rstrip("\n").endswith("`" * 7)
        body = md.split("`" * 7 + "diff\n")[1]
        assert "&lt;script>alert(1)&lt;/script>" in body  # XML text as it is

    def test_md_fence_minimum(self) -> None:
        assert md_fence("no ticks") == "```"
        assert md_fence("a ```` b") == "`````"

    def test_md_escape_control_chars_and_newlines(self) -> None:
        assert md_escape("a\nb\rc\x00d") == "a b c d"

    def test_very_long_line_is_kept_whole(self) -> None:
        long_value = "x" * 20000
        md = render_markdown(_report(OLD, NEW.replace("Block SSH", long_value)))
        assert long_value in md


class TestHtml:
    def test_self_contained(self) -> None:
        page = render_html(_report())
        assert page.startswith("<!DOCTYPE html>")
        assert "<script" not in page.lower()
        assert "src=" not in page
        assert "href=" not in page
        assert "@import" not in page
        assert "default-src 'none'" in page

    def test_every_config_value_is_escaped(self) -> None:
        page = render_html(_report())
        assert "<script>" not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        # The raw config text has &amp;, which the page escapes again.
        assert "&amp;amp;" in page
        assert "User added: &lt;script&gt;" in page

    def test_header_warning_and_table(self) -> None:
        page = render_html(_report())
        assert html_text(SECRETS_WARNING) in page
        assert "<h1>Config changes</h1>" in page
        assert '<td>packages</td><td class="changed">Changed</td>' in page
        assert "run #2" in page

    def test_diff_in_pre_with_line_classes(self) -> None:
        page = render_html(_report())
        pre = page.split("<pre>")[1].split("</pre>")[0]
        assert '<span class="add">+' in pre
        assert '<span class="del">-' in pre
        assert "Block SSH" in pre

    def test_very_long_line_wraps(self) -> None:
        long_value = "y" * 20000
        page = render_html(_report(OLD, NEW.replace("Block SSH", long_value)))
        assert long_value in page
        assert "overflow-wrap:anywhere" in page


def html_text(text: str) -> str:
    import html

    return html.escape(text, quote=True)


def test_render_text_is_the_plain_diff() -> None:
    report = _report()
    assert render(report, ReportFormat.TEXT) == report.diff
    assert render(report, ReportFormat.MD) == render_markdown(report)
    assert render(report, ReportFormat.HTML) == render_html(report)


class TestWriteReport:
    def test_refuses_to_overwrite(self, tmp_path: Path) -> None:
        target = tmp_path / "r.md"
        target.write_text("keep", encoding="utf-8")
        with pytest.raises(FileExistsError):
            write_report(target, "new")
        assert target.read_text(encoding="utf-8") == "keep"

    def test_force_overwrites(self, tmp_path: Path) -> None:
        target = tmp_path / "r.md"
        target.write_text("old content that is longer", encoding="utf-8")
        write_report(target, "new", force=True)
        assert target.read_text(encoding="utf-8") == "new"

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes")
    def test_owner_only(self, tmp_path: Path) -> None:
        target = tmp_path / "r.html"
        write_report(target, "x")
        assert target.stat().st_mode & 0o777 == 0o600
        loose = tmp_path / "loose.html"
        loose.write_text("x", encoding="utf-8")
        loose.chmod(0o644)
        write_report(loose, "y", force=True)
        assert loose.stat().st_mode & 0o777 == 0o600

    def test_utf8(self, tmp_path: Path) -> None:
        target = tmp_path / "r.md"
        write_report(target, "Grüße")
        assert target.read_bytes() == "Grüße".encode()


def test_module_has_no_secret_redaction() -> None:
    # B2 adds redaction; this feature must show the diff as it is.
    report = _report(OLD, OLD.replace("<uid>0</uid>", "<bcrypt-hash>$2y$10$abc</bcrypt-hash>"))
    assert "$2y$10$abc" in diff_report.render_markdown(report)
