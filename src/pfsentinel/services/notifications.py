"""Notification service: Telegram, Slack, Discord, webhook, email, system log, desktop."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from enum import IntEnum
from typing import Any
from urllib.parse import urlparse
from xml.sax.saxutils import escape as xml_escape

import requests

from pfsentinel.models.backup import BackupRecord, human_size
from pfsentinel.models.config import NotificationConfig
from pfsentinel.services import alert_history
from pfsentinel.services import chat_webhooks as hooks
from pfsentinel.services.credentials import CredentialService
from pfsentinel.services.email_sender import SMTP_KEYSTORE_NAME, send_email
from pfsentinel.utils.logging import get_logger, redact_secrets
from pfsentinel.utils.platform import is_linux, is_windows

logger = get_logger(__name__)

# Toasts need a registered AppUserModelID. Windows PowerShell's own ID is
# present on every Windows install, so the toast shows as "Windows PowerShell".
_TOAST_APP_ID = "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe"

# Static script: title and message arrive via environment variables and are
# XML-escaped in Python, so no notification text is ever parsed as PowerShell.
_TOAST_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "[void][Windows.UI.Notifications.ToastNotificationManager,"
    "Windows.UI.Notifications,ContentType=WindowsRuntime];"
    "[void][Windows.Data.Xml.Dom.XmlDocument,"
    "Windows.Data.Xml.Dom.XmlDocument,ContentType=WindowsRuntime];"
    "$x=New-Object Windows.Data.Xml.Dom.XmlDocument;"
    "$x.LoadXml($env:PFS_TOAST_XML);"
    "$t=[Windows.UI.Notifications.ToastNotification]::new($x);"
    "[Windows.UI.Notifications.ToastNotificationManager]::"
    "CreateToastNotifier($env:PFS_TOAST_APP_ID).Show($t)"
)


def build_toast_xml(title: str, message: str) -> str:
    return (
        '<toast duration="short"><visual><binding template="ToastGeneric">'
        f"<text>{xml_escape(title)}</text><text>{xml_escape(message)}</text>"
        '</binding></visual><audio src="ms-winsoundevent:Notification.Default"/></toast>'
    )


def show_windows_toast(title: str, message: str) -> None:
    """Show a toast through the WinRT API via built-in Windows PowerShell.

    Raises on failure so the caller can report it. Needs no third-party package.
    """
    _run_powershell(
        _TOAST_SCRIPT,
        {"PFS_TOAST_XML": build_toast_xml(title, message), "PFS_TOAST_APP_ID": _TOAST_APP_ID},
    )


class AlertKind(IntEnum):
    """Kinds of alert, valued by their fixed Windows Event Log event ID."""

    BACKUP_OK = 1000
    BACKUP_FAILED = 1001
    RISKY_CHANGE = 1002
    NO_RECENT_BACKUP = 1003
    RESTORE_CHECK_FAILED = 1004
    SECOND_COPY_FAILED = 1005
    UPDATE_AVAILABLE = 1006
    DAILY_DIGEST = 1007
    BACKUP_PARTIAL = 1008
    LOCK_UNSUPPORTED = 1009
    BASELINE_DRIFT = 1010
    PFSENSE_UPDATED = 1011

    @property
    def entry_type(self) -> str:
        if self in (
            AlertKind.BACKUP_OK,
            AlertKind.UPDATE_AVAILABLE,
            AlertKind.DAILY_DIGEST,
            AlertKind.PFSENSE_UPDATED,
        ):
            return "Information"
        if self in (
            AlertKind.RISKY_CHANGE,
            AlertKind.BACKUP_PARTIAL,
            AlertKind.LOCK_UNSUPPORTED,
            AlertKind.BASELINE_DRIFT,
        ):
            return "Warning"
        return "Error"


EVENT_SOURCE = "pfSentinel"

# Static scripts: the event text arrives through environment variables, so no
# message is ever parsed as PowerShell.
_EVENT_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "Write-EventLog -LogName Application -Source $env:PFS_EVENT_SOURCE "
    "-EventId ([int]$env:PFS_EVENT_ID) -EntryType $env:PFS_EVENT_TYPE "
    "-Message $env:PFS_EVENT_MSG"
)
_REGISTER_SCRIPT = (
    "$ErrorActionPreference='Stop';"
    "if (-not [System.Diagnostics.EventLog]::SourceExists($env:PFS_EVENT_SOURCE)) "
    "{ New-EventLog -LogName Application -Source $env:PFS_EVENT_SOURCE }"
)


def _powershell() -> str:
    # Absolute path, so a powershell.exe earlier on PATH cannot be picked up.
    system_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    return os.path.join(system_root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")


def _run_powershell(script: str, env_extra: dict[str, str]) -> None:
    env = dict(os.environ)
    env.update(env_extra)
    result = subprocess.run(
        [_powershell(), "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    if result.returncode != 0:
        raise RuntimeError((result.stderr or result.stdout or "powershell failed").strip()[:300])


def register_event_source() -> None:
    """Register the "pfSentinel" Application log source (Windows, needs admin once)."""
    _run_powershell(_REGISTER_SCRIPT, {"PFS_EVENT_SOURCE": EVENT_SOURCE})


# notify-send fails this way when a session bus exists but no notification
# daemon runs on it (a headless machine): that is "no desktop", not an error.
_NO_NOTIFICATION_DAEMON = ("org.freedesktop.Notifications", "ServiceUnknown")


def _has_desktop_session() -> bool:
    return any(
        os.environ.get(name) for name in ("DISPLAY", "WAYLAND_DISPLAY", "DBUS_SESSION_BUS_ADDRESS")
    )


def show_linux_notification(title: str, message: str, kind: AlertKind) -> bool:
    """Show a freedesktop notification through notify-send.

    Returns False, without error, when there is no desktop to show it on: not
    Linux, notify-send not installed, no session, or no notification daemon.
    Raises RuntimeError when notify-send itself fails.
    """
    if not is_linux() or not _has_desktop_session():
        return False
    notify_send = shutil.which("notify-send")
    if notify_send is None:
        return False
    urgency = "critical" if kind.entry_type == "Error" else "normal"
    # The summary is plain text; the body may be read as markup, so escape it.
    # "--" ends the options: a title starting with "-" stays a title.
    result = subprocess.run(
        [
            notify_send,
            "--app-name=pfSentinel",
            f"--urgency={urgency}",
            "--",
            title,
            xml_escape(message),
        ],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    if result.returncode == 0:
        return True
    error = (result.stderr or result.stdout or "notify-send failed").strip()
    if any(marker in error for marker in _NO_NOTIFICATION_DAEMON):
        logger.debug(f"No desktop notification service: {error[:200]}")
        return False
    raise RuntimeError(error[:300])


def write_system_log(kind: AlertKind, title: str, message: str) -> None:
    """Write one alert to the Windows Event Log, or to syslog/journald on Linux."""
    text = f"{title}\n{message}"
    if is_windows():
        try:
            _run_powershell(
                _EVENT_SCRIPT,
                {
                    "PFS_EVENT_SOURCE": EVENT_SOURCE,
                    "PFS_EVENT_ID": str(int(kind)),
                    "PFS_EVENT_TYPE": kind.entry_type,
                    "PFS_EVENT_MSG": text,
                },
            )
        except RuntimeError as e:
            if "source" in str(e).lower():
                raise RuntimeError(
                    "Event source 'pfSentinel' is not registered. In an administrator "
                    "PowerShell, run: pfs notify eventlog enable"
                ) from e
            raise
        return
    import syslog

    priority = {
        "Information": syslog.LOG_INFO,
        "Warning": syslog.LOG_WARNING,
        "Error": syslog.LOG_ERR,
    }[kind.entry_type]
    syslog.openlog("pfsentinel", 0, syslog.LOG_USER)
    for line in text.splitlines():
        syslog.syslog(priority, f"[{int(kind)}] {line}")
    syslog.closelog()


def describe_send_error(error: Exception) -> str:
    """A user-facing description of a failed send that never contains a secret.

    requests puts the full URL into its messages, and for Telegram (token in
    the path) and Slack (the URL is the credential) that URL is the secret.
    """
    if isinstance(error, requests.HTTPError) and error.response is not None:
        resp = error.response
        return f"HTTP {resp.status_code} {resp.reason or ''}".strip()
    if isinstance(error, requests.RequestException):
        return f"{type(error).__name__}: {redact_secrets(str(error))}"
    return redact_secrets(str(error))


@contextmanager
def _quiet_urllib3() -> Iterator[None]:
    """Keep urllib3 debug lines (they quote the URL path) out of the log."""
    urllib3_logger = logging.getLogger("urllib3")
    prev_level = urllib3_logger.level
    urllib3_logger.setLevel(logging.WARNING)
    try:
        yield
    finally:
        urllib3_logger.setLevel(prev_level)


def _scrub(text: str, secrets: list[str]) -> str:
    """Remove each secret, and the path and query of each secret URL, from text."""
    for secret in secrets:
        if not secret:
            continue
        text = text.replace(secret, "<redacted>")
        parts = urlparse(secret)
        tail = parts.path + (f"?{parts.query}" if parts.query else "")
        if len(tail) > 1:
            text = text.replace(tail, "/<redacted>")
    return redact_secrets(text)


def post_webhook(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    secrets: list[str] | None = None,
) -> None:
    """POST JSON once, with a timeout and no redirects.

    Raises RuntimeError on any failure. Its message never holds the URL or
    a header value: both can be the credential.
    """
    hidden = [url, *(headers or {}).values(), *(secrets or [])]
    try:
        with _quiet_urllib3():
            resp = requests.post(
                url, json=payload, headers=headers, timeout=10, allow_redirects=False
            )
            if resp.status_code in range(300, 400):
                raise RuntimeError(
                    f"HTTP {resp.status_code}: the webhook answered with a redirect, "
                    "which pfSentinel does not follow"
                )
            resp.raise_for_status()
    except requests.RequestException as e:
        raise RuntimeError(_scrub(describe_send_error(e), hidden)) from None


def _level(kind: AlertKind | None) -> str:
    return kind.entry_type.lower() if kind is not None else "information"


TELEGRAM_MAX_CHARS = 4096
_TRUNCATED = "\n... (cut: Telegram allows 4096 characters)"


def telegram_text(title: str, message: str) -> str:
    """Title and message as plain text, at most 4096 characters.

    Sent without a parse mode: with Markdown, an odd number of "_" (a
    Windows path, a device ID) made Telegram refuse the alert with HTTP
    400, and escapes inside the bold title showed as backslashes.
    """
    text = f"{title}\n{message}"
    if len(text) <= TELEGRAM_MAX_CHARS:
        return text
    return text[: TELEGRAM_MAX_CHARS - len(_TRUNCATED)] + _TRUNCATED


MAX_FILE_LINES = 12


def success_message(records: list[BackupRecord], label: str | None = None) -> tuple[str, str]:
    """Title and text of a success alert for the files of one run.

    One line per file, so a run that skipped an extra is plain to see.
    The pfSense version and host name come from the config backup.
    """
    from pfsentinel import __version__

    first = records[0]
    device = first.device_id
    name = f"{label} ({device})" if label and label != device else device
    title = (
        "pfSentinel - Backup Complete"
        if len(records) == 1
        else f"pfSentinel - {len(records)} Backups Complete"
    )
    lines = [f"Device: {name}"]
    hostname = next((r.device_hostname for r in records if r.device_hostname), None)
    if hostname:
        lines.append(f"Host: {hostname}")
    version = next((r.pfsense_version for r in records if r.pfsense_version), None)
    if version:
        lines.append(f"pfSense: {version}")
    run = first.run_number or first.sequence
    lines.append(f"Run: #{run} at {first.created_at.strftime('%Y-%m-%d %H:%M')}")
    total = human_size(sum(r.size_bytes for r in records))
    encrypted = ", encrypted" if all(r.encrypted for r in records) else ""
    lines.append(f"Files: {len(records)}, {total} in total{encrypted}")
    for r in records[:MAX_FILE_LINES]:
        changes = f", changes: {r.changes_label}" if r.changes else ""
        lines.append(f"- {r.type_label}: {r.size_human}{changes}")
    if len(records) > MAX_FILE_LINES:
        lines.append(f"- and {len(records) - MAX_FILE_LINES} more")
    lines.append(f"pfSentinel: {__version__}")
    return title, "\n".join(lines)


class NotificationService:
    """Dispatches notifications to configured channels."""

    def __init__(self, config: NotificationConfig, credential_service: CredentialService) -> None:
        self._config = config
        self._creds = credential_service

    def notify_success(
        self, record: BackupRecord | list[BackupRecord], label: str | None = None
    ) -> None:
        # With the daily digest on, successful backups are only in the digest.
        if not self._config.notify_on_success or self._config.digest_enabled:
            return

        records = record if isinstance(record, list) else [record]
        if not records:
            return
        title, msg = success_message(records, label)
        results = self._dispatch(title, msg, success=True, kind=AlertKind.BACKUP_OK)
        for channel, err in results.items():
            if err:
                logger.warning(f"{channel} backup-success notification failed: {err}")

    def notify_failure(self, device_id: str, error: str) -> None:
        self.alert(
            AlertKind.BACKUP_FAILED,
            "pfSentinel - Backup Failed",
            f"Device: {device_id}\nError: {error}",
        )

    def alert(self, kind: AlertKind, title: str, message: str) -> dict[str, str | None]:
        """Send a problem alert (anything but BACKUP_OK) to every enabled channel."""
        if self._config.digest_enabled:
            alert_history.record_alert(kind, title, message)
        if not self._config.notify_on_failure:
            return {}
        results = self._dispatch(title, message, success=False, kind=kind)
        for channel, err in results.items():
            if err:
                logger.warning(f"{channel} alert ({kind.name}) failed: {err}")
        return results

    def send_digest(self, title: str, message: str, has_problems: bool) -> dict[str, str | None]:
        """Send the daily digest to every enabled channel. Returns per-channel results."""
        results = self._dispatch(
            title, message, success=not has_problems, kind=AlertKind.DAILY_DIGEST
        )
        for channel, err in results.items():
            if err:
                logger.warning(f"{channel} daily digest failed: {err}")
        return results

    def notify_info(self, title: str, message: str) -> dict[str, str | None]:
        """Dispatch an informational notification. Returns per-channel results.

        Returns a dict mapping channel name -> None (success) or error string (failure).
        """
        return self._dispatch(title, message, success=True)

    def _dispatch(
        self, title: str, message: str, success: bool, kind: AlertKind | None = None
    ) -> dict[str, str | None]:
        """Send to all enabled channels. Returns {channel: error_or_None}."""
        results: dict[str, str | None] = {}
        event_kind = kind or (AlertKind.BACKUP_OK if success else AlertKind.BACKUP_FAILED)

        if self._config.windows_event_log_enabled:
            channel = "Windows Event Log" if is_windows() else "System log"
            try:
                write_system_log(event_kind, title, message)
                results[channel] = None
            except Exception as e:
                reason = redact_secrets(str(e))
                logger.warning(f"{channel} write failed: {reason}")
                results[channel] = reason

        if self._config.telegram_enabled:
            try:
                self._send_telegram(title, message)
                results["Telegram"] = None
            except Exception as e:
                reason = describe_send_error(e)
                logger.warning(f"Telegram notification failed: {reason}")
                results["Telegram"] = reason

        for channel, sender in self._webhook_channels():
            try:
                sender(title, message, success, kind)
                results[channel] = None
            except Exception as e:
                reason = describe_send_error(e)
                logger.warning(f"{channel} notification failed: {reason}")
                results[channel] = reason

        if self._config.windows_toast_enabled and is_windows():
            try:
                self._send_windows_toast(title, message, success)
                results["Windows Toast"] = None
            except Exception as e:
                reason = describe_send_error(e)
                logger.debug(f"Windows toast failed: {reason}")
                results["Windows Toast"] = reason

        if self._config.linux_desktop_enabled and is_linux():
            try:
                if show_linux_notification(title, message, event_kind):
                    results["Desktop"] = None
            except Exception as e:
                reason = redact_secrets(str(e))
                logger.debug(f"Desktop notification failed: {reason}")
                results["Desktop"] = reason

        if self._config.email_enabled:
            try:
                self._send_email(title, message, event_kind)
                results["Email"] = None
            except Exception as e:
                reason = describe_send_error(e)
                logger.warning(f"Email notification failed: {reason}")
                results["Email"] = reason

        return results

    def _send_email(self, title: str, message: str, kind: AlertKind) -> None:
        password = (
            self._creds.get_secret(SMTP_KEYSTORE_NAME) if self._config.email_username else None
        )
        body = f"{message}\n\n--\npfSentinel event {int(kind)} ({kind.name})\n"
        send_email(self._config, password, title, body)

    def _send_telegram(self, title: str, message: str) -> None:
        token = self._creds.get_telegram_token()
        chat_id = self._config.telegram_chat_id

        if not token or not chat_id:
            raise RuntimeError("Telegram not configured: missing token or chat_id")

        # Suppress urllib3/requests debug logging to prevent token-in-URL leaking
        # into log output.  The Telegram Bot API requires the token in the URL path.
        urllib3_logger = logging.getLogger("urllib3")
        prev_level = urllib3_logger.level
        urllib3_logger.setLevel(logging.WARNING)
        try:
            text = telegram_text(title, message)
            url = f"https://api.telegram.org/bot{token}/sendMessage"
            resp = requests.post(
                url,
                json={"chat_id": chat_id, "text": text},
                timeout=10,
                allow_redirects=False,
            )
            resp.raise_for_status()
        finally:
            urllib3_logger.setLevel(prev_level)
        logger.debug("Telegram notification sent")

    def _webhook_channels(
        self,
    ) -> list[tuple[str, Callable[[str, str, bool, AlertKind | None], None]]]:
        """The enabled webhook channels, in send order."""
        channels: list[tuple[str, Callable[[str, str, bool, AlertKind | None], None]]] = []
        if self._config.slack_enabled:
            channels.append(("Slack", self._send_slack))
        if self._config.discord_enabled:
            channels.append(("Discord", self._send_discord))
        if self._config.webhook_enabled:
            channels.append(("Webhook", self._send_webhook))
        return channels

    def send_to(self, channel: str, title: str, message: str) -> str | None:
        """Send one message to one webhook channel, enabled or not.

        For ``pfs notify <channel> test``. Returns None, or the error.
        """
        senders = {
            "Slack": self._send_slack,
            "Discord": self._send_discord,
            "Webhook": self._send_webhook,
        }
        try:
            senders[channel](title, message, True, None)
        except Exception as e:
            return describe_send_error(e)
        return None

    @staticmethod
    def _fields(success: bool, kind: AlertKind | None) -> tuple[str, int | None, str]:
        """Kind name, event ID and level for a payload.

        No kind means a test or info message: kind "INFO" and no event ID.
        """
        if kind is None and not success:
            kind = AlertKind.BACKUP_FAILED
        if kind is None:
            return "INFO", None, "information"
        return kind.name, int(kind), _level(kind)

    def _send_slack(
        self, title: str, message: str, success: bool, kind: AlertKind | None = None
    ) -> None:
        webhook_url = self._creds.get_slack_webhook()
        if not webhook_url:
            raise RuntimeError("Slack not configured: missing webhook URL")

        # Validate webhook URL to prevent SSRF / data exfiltration
        parsed = urlparse(webhook_url)
        if parsed.scheme != "https":
            raise RuntimeError("Slack webhook must use HTTPS")
        if not parsed.hostname or (
            parsed.hostname != "hooks.slack.com"
            and not parsed.hostname.endswith(".hooks.slack.com")
        ):
            # Refuse rather than warn: the message carries backup details, and
            # a webhook stored for some other host would send them there.
            raise RuntimeError(
                f"Slack webhook host must be hooks.slack.com, not {parsed.hostname!r}. "
                "Run: pfs notify slack setup"
            )

        post_webhook(webhook_url, hooks.slack_payload(title, message, *self._fields(success, kind)))
        logger.debug("Slack notification sent")

    def _send_discord(
        self, title: str, message: str, success: bool, kind: AlertKind | None = None
    ) -> None:
        url = self._creds.get_secret(hooks.DISCORD_URL_NAME)
        if not url:
            raise RuntimeError("Discord not configured: missing webhook URL")
        try:
            url = hooks.check_discord_url(url)
        except hooks.WebhookURLError as e:
            raise RuntimeError(f"{e}. Run: pfs notify discord setup") from None
        post_webhook(url, hooks.discord_payload(title, message, *self._fields(success, kind)))
        logger.debug("Discord notification sent")

    def _send_webhook(
        self, title: str, message: str, success: bool, kind: AlertKind | None = None
    ) -> None:
        url = self._creds.get_secret(hooks.WEBHOOK_URL_NAME)
        if not url:
            raise RuntimeError("Webhook not configured: missing URL")
        try:
            url = hooks.check_webhook_url(url, allow_http=self._config.webhook_allow_http)
        except hooks.WebhookURLError as e:
            raise RuntimeError(f"{e}. Run: pfs notify webhook setup") from None
        headers: dict[str, str] = {}
        name = self._config.webhook_header_name
        if name:
            value = self._creds.get_secret(hooks.WEBHOOK_HEADER_VALUE_NAME)
            if not value:
                raise RuntimeError(
                    f"Webhook header {name} has no value stored. Run: pfs notify webhook setup"
                )
            headers[name] = value
        post_webhook(
            url,
            hooks.webhook_payload(title, message, *self._fields(success, kind)),
            headers=headers or None,
        )
        logger.debug("Webhook notification sent")

    def _send_windows_toast(self, title: str, message: str, success: bool) -> None:
        show_windows_toast(title, message)
        logger.debug("Windows toast notification sent")
