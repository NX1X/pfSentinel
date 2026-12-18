"""Discord, the generic webhook and Slack Block Kit: payloads, URL checks, sending."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest
import requests
import responses

from pfsentinel import __version__
from pfsentinel.models.config import NotificationConfig
from pfsentinel.services import chat_webhooks as hooks
from pfsentinel.services.credentials import CredentialService
from pfsentinel.services.notifications import AlertKind, NotificationService

DISCORD = "https://discord.com/api/webhooks/123456/DISCORDsecretTOKEN"
WEBHOOK = "https://alerts.example.com/hook/WEBHOOKsecretPATH"
TIME = "2026-12-18T10:00:00+01:00"
MESSAGE = "Device: home-fw\nError: connection refused"


# ---------------------------------------------------------------------------
# URL checks
# ---------------------------------------------------------------------------


class TestWebhookURL:
    @pytest.mark.parametrize(
        "url",
        [
            "https://alerts.example.com/x",
            "https://192.168.1.5:8443/hook?token=abc",
        ],
    )
    def test_https_is_accepted(self, url: str) -> None:
        assert hooks.check_webhook_url(f"  {url} ") == url

    @pytest.mark.parametrize(
        "url",
        [
            "http://192.168.1.5/hook",
            "http://10.0.0.2/hook",
            "http://127.0.0.1:8080/hook",
            "http://[fd00::1]/hook",
            "http://localhost/hook",
            "http://nas.home.arpa/hook",
            "http://nas.local/hook",
        ],
    )
    def test_http_to_the_lan_needs_allow_http(self, url: str) -> None:
        assert hooks.check_webhook_url(url, allow_http=True) == url
        with pytest.raises(hooks.WebhookURLError, match="not allowed"):
            hooks.check_webhook_url(url)

    @pytest.mark.parametrize(
        "url", ["http://alerts.example.com/hook", "http://8.8.8.8/hook", "http://nas.lan/x"]
    )
    def test_http_to_the_internet_is_always_refused(self, url: str) -> None:
        with pytest.raises(hooks.WebhookURLError, match="local network"):
            hooks.check_webhook_url(url, allow_http=True)

    @pytest.mark.parametrize(
        ("url", "match"),
        [
            ("ftp://example.com/x", "https://"),
            ("https:///nohost", "no host"),
            ("https://user:pw@example.com/x", "user name"),
            ("https://example.com/x#frag", "#"),
        ],
    )
    def test_bad_urls(self, url: str, match: str) -> None:
        with pytest.raises(hooks.WebhookURLError, match=match):
            hooks.check_webhook_url(url)


class TestDiscordURL:
    @pytest.mark.parametrize(
        "url",
        [
            DISCORD,
            "https://discordapp.com/api/webhooks/1/x",
            "https://canary.discord.com/api/webhooks/1/x",
            "https://ptb.discord.com/api/webhooks/1/x",
        ],
    )
    def test_discord_hosts(self, url: str) -> None:
        assert hooks.check_discord_url(url) == url

    @pytest.mark.parametrize(
        "url",
        [
            "http://discord.com/api/webhooks/1/x",
            "https://discord.com.evil.example/api/webhooks/1/x",
            "https://evil.example/api/webhooks/1/x",
            "https://discordx.com/api/webhooks/1/x",
        ],
    )
    def test_other_hosts_are_refused(self, url: str) -> None:
        with pytest.raises(hooks.WebhookURLError, match="Not a Discord"):
            hooks.check_discord_url(url)

    def test_path_must_be_a_webhook(self) -> None:
        with pytest.raises(hooks.WebhookURLError, match="/api/webhooks/"):
            hooks.check_discord_url("https://discord.com/channels/1/2")


class TestHeaderName:
    def test_valid(self) -> None:
        assert hooks.check_header_name(" Authorization ") == "Authorization"
        assert hooks.check_header_name("X-Api-Key") == "X-Api-Key"

    @pytest.mark.parametrize("name", ["", "Bad Name", "X:Y", "-x", "a" * 65, "Bad\r\nX"])
    def test_invalid(self, name: str) -> None:
        with pytest.raises(hooks.WebhookURLError):
            hooks.check_header_name(name)

    @pytest.mark.parametrize("name", ["Host", "content-type", "Content-Length"])
    def test_reserved(self, name: str) -> None:
        with pytest.raises(hooks.WebhookURLError, match="cannot be replaced"):
            hooks.check_header_name(name)


# ---------------------------------------------------------------------------
# Payloads
# ---------------------------------------------------------------------------


class TestPayloads:
    def test_device_line(self) -> None:
        assert hooks.device_of(MESSAGE) == "home-fw"
        assert hooks.device_of("Installed: v1\nNotes") is None

    def test_webhook_payload_is_the_documented_object(self) -> None:
        payload = hooks.webhook_payload("T", MESSAGE, "BACKUP_FAILED", 1001, "error", TIME)
        assert payload == {
            "source": "pfSentinel",
            "schema": 1,
            "version": __version__,
            "kind": "BACKUP_FAILED",
            "event_id": 1001,
            "level": "error",
            "title": "T",
            "message": MESSAGE,
            "device": "home-fw",
            "time": TIME,
        }

    def test_webhook_time_has_an_offset(self) -> None:
        payload = hooks.webhook_payload("T", "m", "INFO", None, "information")
        assert payload["time"][-6] in "+-"
        assert payload["device"] is None

    def test_slack_blocks_with_text_fallback(self) -> None:
        payload = hooks.slack_payload("Title", MESSAGE, "BACKUP_FAILED", 1001, "error", TIME)
        assert payload["text"].startswith("Title\nDevice: home-fw")
        types = [b["type"] for b in payload["blocks"]]
        assert types == ["header", "section", "section", "context"]
        fields = [f["text"] for f in payload["blocks"][1]["fields"]]
        assert fields == [
            "*Level*\nError",
            "*Device*\nhome-fw",
            "*Kind*\nBACKUP_FAILED",
            "*Event ID*\n1001",
        ]
        assert payload["blocks"][2]["text"] == {"type": "plain_text", "text": MESSAGE}
        assert TIME in payload["blocks"][3]["elements"][0]["text"]

    def test_slack_limits(self) -> None:
        payload = hooks.slack_payload("T" * 400, "x" * 7000, "DAILY_DIGEST", 1007, "information")
        assert len(payload["blocks"][0]["text"]["text"]) <= 150
        sections = [b for b in payload["blocks"] if b["type"] == "section" and "text" in b]
        assert len(sections) == 3
        assert all(len(b["text"]["text"]) <= 3000 for b in sections)
        assert len(payload["text"]) <= 3000

    def test_slack_escapes_the_device(self) -> None:
        payload = hooks.slack_payload("T", "Device: <a&b>", "X", 1, "error")
        assert payload["blocks"][1]["fields"][1]["text"] == "*Device*\n&lt;a&amp;b&gt;"

    @pytest.mark.parametrize(
        ("level", "color"), [("error", 0xE74C3C), ("warning", 0xF1C40F), ("information", 0x2ECC71)]
    )
    def test_discord_embed(self, level: str, color: int) -> None:
        payload = hooks.discord_payload("Title", MESSAGE, "RISKY_CHANGE", 1002, level, TIME)
        assert payload["allowed_mentions"] == {"parse": []}
        embed = payload["embeds"][0]
        assert embed["color"] == color
        assert embed["title"] == "Title"
        assert embed["description"] == MESSAGE
        assert embed["timestamp"] == TIME
        assert {"name": "Event ID", "value": "1002", "inline": True} in embed["fields"]
        assert {"name": "Device", "value": "home-fw", "inline": True} in embed["fields"]

    def test_discord_limits(self) -> None:
        embed = hooks.discord_payload("T" * 300, "m" * 9000, "X", None, "error")["embeds"][0]
        assert len(embed["title"]) <= 256
        assert len(embed["description"]) <= 4096
        assert not any(f["name"] == "Event ID" for f in embed["fields"])


# ---------------------------------------------------------------------------
# Sending through NotificationService
# ---------------------------------------------------------------------------


def _service(**flags) -> NotificationService:
    config = NotificationConfig(windows_toast_enabled=False, linux_desktop_enabled=False, **flags)
    creds = CredentialService()
    creds.store_secret(hooks.DISCORD_URL_NAME, DISCORD)
    creds.store_secret(hooks.WEBHOOK_URL_NAME, WEBHOOK)
    creds.store_slack_webhook("https://hooks.slack.com/services/T0/B0/SLACKsecret")
    return NotificationService(config, creds)


def _body(call) -> dict:
    return json.loads(call.request.body)


class TestDispatch:
    @responses.activate
    def test_every_channel_gets_every_alert(self) -> None:
        for url in (DISCORD, WEBHOOK, "https://hooks.slack.com/services/T0/B0/SLACKsecret"):
            responses.add(responses.POST, url, status=204 if url == DISCORD else 200)
        svc = _service(discord_enabled=True, webhook_enabled=True, slack_enabled=True)
        results = svc.alert(AlertKind.RISKY_CHANGE, "pfSentinel - Risky change", MESSAGE)
        assert results == {"Slack": None, "Discord": None, "Webhook": None}
        sent = {c.request.url.split("/")[2].split(":")[0]: _body(c) for c in responses.calls}
        hook = sent["alerts.example.com"]
        assert (hook["kind"], hook["event_id"], hook["level"]) == ("RISKY_CHANGE", 1002, "warning")
        assert sent["discord.com"]["embeds"][0]["color"] == hooks.DISCORD_COLORS["warning"]
        assert "blocks" in sent["hooks.slack.com"]

    @responses.activate
    def test_digest_reaches_the_webhook(self) -> None:
        responses.add(responses.POST, WEBHOOK)
        svc = _service(webhook_enabled=True)
        assert svc.send_digest("Digest", "all fine", has_problems=False) == {"Webhook": None}
        assert _body(responses.calls[0])["kind"] == "DAILY_DIGEST"

    @responses.activate
    def test_test_message_has_kind_info(self) -> None:
        responses.add(responses.POST, WEBHOOK)
        assert _service(webhook_enabled=True).notify_info("t", "m") == {"Webhook": None}
        body = _body(responses.calls[0])
        assert (body["kind"], body["event_id"], body["level"]) == ("INFO", None, "information")

    @responses.activate
    def test_success_respects_notify_on_success(self) -> None:
        responses.add(responses.POST, WEBHOOK)
        svc = _service(webhook_enabled=True, notify_on_success=False)
        from tests.unit.test_notifications import _make_record

        svc.notify_success(_make_record())
        assert len(responses.calls) == 0

    @responses.activate
    def test_alerts_respect_notify_on_failure(self) -> None:
        responses.add(responses.POST, DISCORD)
        svc = _service(discord_enabled=True, notify_on_failure=False)
        assert svc.alert(AlertKind.BACKUP_FAILED, "t", "m") == {}
        assert len(responses.calls) == 0

    @responses.activate
    def test_one_failing_channel_does_not_stop_the_others(self) -> None:
        responses.add(responses.POST, DISCORD, status=500)
        responses.add(responses.POST, WEBHOOK, body=requests.ConnectionError("down"))
        responses.add(responses.POST, "https://hooks.slack.com/services/T0/B0/SLACKsecret")
        svc = _service(discord_enabled=True, webhook_enabled=True, slack_enabled=True)
        results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        assert results["Discord"] == "HTTP 500 Internal Server Error"
        assert "ConnectionError" in (results["Webhook"] or "")
        assert results["Slack"] is None

    @responses.activate
    def test_redirect_is_a_failure_and_not_followed(self) -> None:
        responses.add(
            responses.POST, WEBHOOK, status=302, headers={"Location": "https://other.example/"}
        )
        results = _service(webhook_enabled=True).alert(AlertKind.BACKUP_FAILED, "t", "m")
        assert "redirect" in (results["Webhook"] or "")
        assert len(responses.calls) == 1

    @responses.activate
    def test_header_is_sent(self) -> None:
        responses.add(responses.POST, WEBHOOK)
        svc = _service(webhook_enabled=True, webhook_header_name="Authorization")
        svc._creds.store_secret(hooks.WEBHOOK_HEADER_VALUE_NAME, "Bearer HEADERsecret")
        assert svc.alert(AlertKind.BACKUP_FAILED, "t", "m") == {"Webhook": None}
        assert responses.calls[0].request.headers["Authorization"] == "Bearer HEADERsecret"

    def test_missing_header_value_is_reported(self) -> None:
        svc = _service(webhook_enabled=True, webhook_header_name="Authorization")
        with patch("pfsentinel.services.notifications.requests.post") as post:
            results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        post.assert_not_called()
        assert "no value stored" in (results["Webhook"] or "")

    def test_http_url_without_allow_http_is_not_used(self) -> None:
        svc = _service(webhook_enabled=True)
        svc._creds.store_secret(hooks.WEBHOOK_URL_NAME, "http://192.168.1.5/hook")
        with patch("pfsentinel.services.notifications.requests.post") as post:
            results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        post.assert_not_called()
        assert "not allowed" in (results["Webhook"] or "")

    @pytest.mark.parametrize(
        ("flag", "name", "url"),
        [
            ("discord_enabled", hooks.DISCORD_URL_NAME, "https://evil.example/api/webhooks/1/x"),
        ],
    )
    def test_stored_url_on_another_host_is_refused(self, flag: str, name: str, url: str) -> None:
        svc = _service(**{flag: True})
        svc._creds.store_secret(name, url)
        with patch("pfsentinel.services.notifications.requests.post") as post:
            results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        post.assert_not_called()
        assert "Not a" in next(iter(results.values())) or ""

    def test_not_configured(self) -> None:
        config = NotificationConfig(windows_toast_enabled=False, discord_enabled=True)
        svc = NotificationService(config, CredentialService())
        results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        assert "not configured" in (results["Discord"] or "")


class TestSecretsNeverReachOutput:
    SECRETS = ("DISCORDsecretTOKEN", "WEBHOOKsecretPATH", "HEADERsecret")

    def _assert_clean(self, *texts: str) -> None:
        for text in texts:
            for secret in self.SECRETS:
                assert secret not in text

    @responses.activate
    def test_connection_errors_hide_urls_and_header(self, caplog) -> None:
        # The message that urllib3 really writes: it quotes the path and the query.
        for url in (DISCORD, WEBHOOK):
            path = "/" + url.split("/", 3)[3]
            responses.add(
                responses.POST,
                url,
                body=requests.ConnectionError(
                    f"HTTPSConnectionPool(host='x', port=443): Max retries exceeded with url: "
                    f"{path} (Caused by NewConnectionError) {url}"
                ),
            )
        svc = _service(
            discord_enabled=True,
            webhook_enabled=True,
            webhook_header_name="X-Api-Key",
        )
        svc._creds.store_secret(hooks.WEBHOOK_HEADER_VALUE_NAME, "HEADERsecret")
        with caplog.at_level("DEBUG"):
            results = svc.alert(AlertKind.BACKUP_FAILED, "t", "m")
        assert all(v and "ConnectionError" in v for v in results.values())
        self._assert_clean(caplog.text, *(v or "" for v in results.values()))

    @responses.activate
    def test_send_to_hides_the_url(self) -> None:
        responses.add(responses.POST, WEBHOOK, body=requests.ConnectionError(f"failed {WEBHOOK}"))
        err = _service().send_to("Webhook", "t", "m")
        assert err is not None
        self._assert_clean(err)

    def test_redact_secrets_knows_discord_and_urllib3_paths(self) -> None:
        from pfsentinel.utils.logging import redact_secrets

        text = redact_secrets(
            f"{DISCORD} and Max retries exceeded with url: /services/T/B/SLACKsecret (x)"
        )
        assert "DISCORDsecretTOKEN" not in text
        assert "SLACKsecret" not in text
