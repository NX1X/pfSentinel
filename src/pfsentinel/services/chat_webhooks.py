"""Payloads and URL checks for the webhook channels: Slack, Discord, generic.

Pure functions only: no network, no credential store. NotificationService
sends what these build.

Every webhook URL here is a secret (the URL alone lets anyone post), so it
lives in the credential store and never in config.json. The host checks
refuse a URL for any other host, so a typo cannot send backup details to a
stranger.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime
from typing import Any
from urllib.parse import SplitResult, urlsplit

# Credential store entry names (not secrets themselves).
WEBHOOK_URL_NAME = "__webhook_url__"  # noqa: S105
WEBHOOK_HEADER_VALUE_NAME = "__webhook_header_value__"  # noqa: S105
DISCORD_URL_NAME = "__discord_webhook__"  # noqa: S105

# Format of the generic webhook payload. Raise it only for a change that
# breaks a receiver (a field removed or its meaning changed).
WEBHOOK_SCHEMA = 1

# Discord's official webhook hosts (Discord Inc., US).
DISCORD_HOSTS = frozenset(
    {"discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com"}
)

# Header names a custom auth header must not replace.
_RESERVED_HEADERS = frozenset(
    {"host", "content-type", "content-length", "transfer-encoding", "connection", "user-agent"}
)
_HEADER_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,63}")

# Host names reserved for the local network: RFC 8375 and RFC 6762.
_LOCAL_SUFFIXES = (".home.arpa", ".local")


class WebhookURLError(ValueError):
    """A webhook URL that pfSentinel refuses to send to."""


# ---------------------------------------------------------------------------
# URL checks
# ---------------------------------------------------------------------------


def _split(url: str, what: str) -> SplitResult:
    parts = urlsplit(url.strip())
    if not parts.hostname:
        raise WebhookURLError(f"{what} has no host name")
    if "@" in parts.netloc:
        raise WebhookURLError(f"{what} must not contain a user name or password")
    if parts.fragment:
        raise WebhookURLError(f"{what} must not contain #")
    return parts


def is_local_host(host: str) -> bool:
    """True for a private, loopback or link-local IP address, or a local-only name."""
    host = host.strip("[]").lower()
    if host == "localhost" or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def check_webhook_url(url: str, allow_http: bool = False) -> str:
    """Check a generic webhook URL. Returns it stripped, or raises WebhookURLError.

    https only. Plain http only when ``allow_http`` is set and the host is
    on the local network (a private IP address, localhost, *.home.arpa or
    *.local).
    """
    parts = _split(url, "Webhook URL")
    scheme = parts.scheme.lower()
    if scheme == "http":
        if not is_local_host(parts.hostname or ""):
            raise WebhookURLError(
                "Plain http is only for a host on your local network "
                "(a private IP address, localhost, *.home.arpa or *.local). Use https://"
            )
        if not allow_http:
            raise WebhookURLError("Webhook URL uses plain http, which is not allowed. Use https://")
    elif scheme != "https":
        raise WebhookURLError("Webhook URL must start with https://")
    return url.strip()


def check_discord_url(url: str) -> str:
    """Check a Discord incoming webhook URL. Returns it stripped, or raises."""
    parts = _split(url, "Discord webhook URL")
    host = (parts.hostname or "").lower()
    if parts.scheme.lower() != "https" or host not in DISCORD_HOSTS:
        raise WebhookURLError(
            "Not a Discord webhook URL (expected https://discord.com/api/webhooks/...)"
        )
    if not parts.path.startswith("/api/webhooks/"):
        raise WebhookURLError("Discord webhook URL must have the path /api/webhooks/...")
    return url.strip()


def check_header_name(name: str) -> str:
    """Check the name of the optional auth header. Returns it stripped, or raises."""
    name = name.strip()
    if not _HEADER_NAME_RE.fullmatch(name):
        raise WebhookURLError(
            "Header name: letters, digits and '-' only, at most 64 (for example Authorization)"
        )
    if name.lower() in _RESERVED_HEADERS:
        raise WebhookURLError(f"Header {name} is set by pfSentinel and cannot be replaced")
    return name


# ---------------------------------------------------------------------------
# Common alert fields
# ---------------------------------------------------------------------------


def device_of(message: str) -> str | None:
    """The device named on a "Device: ..." line of an alert, if there is one."""
    for line in message.splitlines():
        if line.startswith("Device: "):
            return line[len("Device: ") :].strip() or None
    return None


def _cut(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    marker = "\n... (cut)"
    return text[: limit - len(marker)] + marker


def _now() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _version() -> str:
    from pfsentinel import __version__

    return __version__


def webhook_payload(
    title: str,
    message: str,
    kind_name: str,
    event_id: int | None,
    level: str,
    time: str | None = None,
) -> dict[str, Any]:
    """The JSON object of the generic webhook. Documented in docs/alerts.md."""
    return {
        "source": "pfSentinel",
        "schema": WEBHOOK_SCHEMA,
        "version": _version(),
        "kind": kind_name,
        "event_id": event_id,
        "level": level,
        "title": title,
        "message": message,
        "device": device_of(message),
        "time": time or _now(),
    }


# ---------------------------------------------------------------------------
# Slack Block Kit
# ---------------------------------------------------------------------------

_SLACK_HEADER_MAX = 150
_SLACK_TEXT_MAX = 3000
_SLACK_MAX_SECTIONS = 10


def _slack_escape(text: str) -> str:
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def slack_payload(
    title: str,
    message: str,
    kind_name: str,
    event_id: int | None,
    level: str,
    time: str | None = None,
) -> dict[str, Any]:
    """A Slack message in Block Kit, with a plain ``text`` fallback for notifications."""
    fields = [{"type": "mrkdwn", "text": f"*Level*\n{level.capitalize()}"}]
    device = device_of(message)
    if device:
        fields.append({"type": "mrkdwn", "text": f"*Device*\n{_slack_escape(device[:1900])}"})
    fields.append({"type": "mrkdwn", "text": f"*Kind*\n{kind_name}"})
    if event_id is not None:
        fields.append({"type": "mrkdwn", "text": f"*Event ID*\n{event_id}"})

    blocks: list[dict[str, Any]] = [
        {"type": "header", "text": {"type": "plain_text", "text": _cut(title, _SLACK_HEADER_MAX)}},
        {"type": "section", "fields": fields},
    ]
    text = _cut(message, _SLACK_TEXT_MAX * _SLACK_MAX_SECTIONS)
    for start in range(0, len(text), _SLACK_TEXT_MAX):
        chunk = text[start : start + _SLACK_TEXT_MAX]
        if chunk.strip():
            blocks.append({"type": "section", "text": {"type": "plain_text", "text": chunk}})
    blocks.append(
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"pfSentinel {_version()} | {time or _now()}"}],
        }
    )
    return {"text": _cut(f"{title}\n{message}", 3000), "blocks": blocks}


# ---------------------------------------------------------------------------
# Discord
# ---------------------------------------------------------------------------

DISCORD_COLORS = {"error": 0xE74C3C, "warning": 0xF1C40F, "information": 0x2ECC71}


def discord_payload(
    title: str,
    message: str,
    kind_name: str,
    event_id: int | None,
    level: str,
    time: str | None = None,
) -> dict[str, Any]:
    """A Discord webhook message with one embed, colored by level. Mentions are off."""
    fields = [{"name": "Level", "value": level.capitalize(), "inline": True}]
    device = device_of(message)
    if device:
        fields.append({"name": "Device", "value": device[:1024], "inline": True})
    fields.append({"name": "Kind", "value": kind_name, "inline": True})
    if event_id is not None:
        fields.append({"name": "Event ID", "value": str(event_id), "inline": True})
    embed = {
        "title": _cut(title, 256),
        # Embed limits: 4096 for the description, 6000 for the whole embed.
        "description": _cut(message, 4000),
        "color": DISCORD_COLORS.get(level, DISCORD_COLORS["error"]),
        "fields": fields,
        "footer": {"text": f"pfSentinel {_version()}"},
        "timestamp": time or _now(),
    }
    # allowed_mentions: an "@everyone" in a message must not ping anyone.
    return {"username": "pfSentinel", "embeds": [embed], "allowed_mentions": {"parse": []}}
