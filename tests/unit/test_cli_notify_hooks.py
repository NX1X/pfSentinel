"""CLI tests for `pfs notify discord|webhook` and the new rows of `pfs notify status`.

The HTTP edge is faked with the recorder of test_cli_notify; config, the
credential store and NotificationService are real.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services import chat_webhooks as hooks
from pfsentinel.services.credentials import CredentialService

from .test_cli_notify import FakeHTTP, _out


@pytest.fixture
def http(monkeypatch: pytest.MonkeyPatch) -> FakeHTTP:
    import requests

    fake = FakeHTTP()
    monkeypatch.setattr(requests, "get", fake.get)
    monkeypatch.setattr(requests, "post", fake.post)
    return fake


DISCORD = "https://discord.com/api/webhooks/123/DISCORDsecretTOKEN"
WEBHOOK = "https://alerts.example.com/hook/WEBHOOKsecretPATH"


def _config_text(cli_config_path: Path) -> str:
    return cli_config_path.read_text(encoding="utf-8")


class TestDiscord:
    def test_setup_stores_the_url_as_a_secret(
        self, cli_runner: CliRunner, saved_config: AppConfig, cli_config_path: Path, http: FakeHTTP
    ) -> None:
        result = cli_runner.invoke(app, ["notify", "discord", "setup"], input=f"{DISCORD}\ny\n")

        assert result.exit_code == 0, _out(result)
        assert CredentialService().get_secret(hooks.DISCORD_URL_NAME) == DISCORD
        assert AppConfig.load().notifications.discord_enabled is True
        assert "DISCORDsecretTOKEN" not in _config_text(cli_config_path)
        assert "DISCORDsecretTOKEN" not in _out(result)
        assert "Test message sent" in _out(result)
        url, payload = http.posts[0]
        assert url == DISCORD
        assert payload["embeds"][0]["title"] == "pfSentinel - Test notification"

    @pytest.mark.parametrize(
        "url",
        [
            "http://discord.com/api/webhooks/1/x",
            "https://discord.com.evil.example/api/webhooks/1/x",
        ],
    )
    def test_setup_refuses_another_host(
        self, cli_runner: CliRunner, saved_config: AppConfig, url: str
    ) -> None:
        result = cli_runner.invoke(app, ["notify", "discord", "setup"], input=f"{url}\n")

        assert result.exit_code == 1
        assert "Not a Discord webhook URL" in _out(result)
        assert CredentialService().get_secret(hooks.DISCORD_URL_NAME) is None
        assert AppConfig.load().notifications.discord_enabled is False

    def test_no_input_aborts_cleanly(self, cli_runner: CliRunner, saved_config: AppConfig) -> None:
        result = cli_runner.invoke(app, ["notify", "discord", "setup"], input="")
        assert "Aborted" in _out(result)

    def test_enable_disable_status(self, cli_runner: CliRunner, saved_config: AppConfig) -> None:
        result = cli_runner.invoke(app, ["notify", "discord", "enable"])
        assert result.exit_code == 1
        assert "pfs notify discord setup" in _out(result)

        CredentialService().store_secret(hooks.DISCORD_URL_NAME, DISCORD)
        assert cli_runner.invoke(app, ["notify", "discord", "enable"]).exit_code == 0
        assert "fully configured" in _out(cli_runner.invoke(app, ["notify", "discord", "status"]))

        assert cli_runner.invoke(app, ["notify", "discord", "disable"]).exit_code == 0
        assert AppConfig.load().notifications.discord_enabled is False
        assert CredentialService().get_secret(hooks.DISCORD_URL_NAME) == DISCORD
        status = _out(cli_runner.invoke(app, ["notify", "discord", "status"]))
        assert "pfs notify discord enable" in status
        assert "DISCORDsecretTOKEN" not in status

    def test_test_command(
        self, cli_runner: CliRunner, saved_config: AppConfig, http: FakeHTTP
    ) -> None:
        result = cli_runner.invoke(app, ["notify", "discord", "test"])
        assert result.exit_code == 1
        assert "not configured" in _out(result)

        CredentialService().store_secret(hooks.DISCORD_URL_NAME, DISCORD)
        result = cli_runner.invoke(app, ["notify", "discord", "test"])
        assert result.exit_code == 0, _out(result)
        assert http.posts[0][0] == DISCORD

    def test_failed_test_hides_the_url(
        self, cli_runner: CliRunner, saved_config: AppConfig, http: FakeHTTP
    ) -> None:
        import requests

        CredentialService().store_secret(hooks.DISCORD_URL_NAME, DISCORD)
        http.post_error = requests.ConnectionError(f"Failed for {DISCORD}")
        result = cli_runner.invoke(app, ["notify", "discord", "test"])

        assert result.exit_code == 1
        assert "Failed to send the test message" in _out(result)
        assert "DISCORDsecretTOKEN" not in _out(result)


class TestWebhook:
    def test_setup_https_with_a_header(
        self, cli_runner: CliRunner, saved_config: AppConfig, cli_config_path: Path, http: FakeHTTP
    ) -> None:
        result = cli_runner.invoke(
            app,
            ["notify", "webhook", "setup", "--header", "Authorization"],
            input=f"{WEBHOOK}\nBearer HEADERsecret\nn\n",
        )

        assert result.exit_code == 0, _out(result)
        creds = CredentialService()
        assert creds.get_secret(hooks.WEBHOOK_URL_NAME) == WEBHOOK
        assert creds.get_secret(hooks.WEBHOOK_HEADER_VALUE_NAME) == "Bearer HEADERsecret"
        n = AppConfig.load().notifications
        assert (n.webhook_enabled, n.webhook_header_name, n.webhook_allow_http) == (
            True,
            "Authorization",
            False,
        )
        text = _config_text(cli_config_path)
        assert "WEBHOOKsecretPATH" not in text
        assert "HEADERsecret" not in text
        assert "HEADERsecret" not in _out(result)
        assert http.posts == []

    def test_setup_without_header_clears_an_old_one(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        CredentialService().store_secret(hooks.WEBHOOK_HEADER_VALUE_NAME, "old")
        config = AppConfig.load()
        config.notifications.webhook_header_name = "X-Old"
        config.save()
        result = cli_runner.invoke(app, ["notify", "webhook", "setup"], input=f"{WEBHOOK}\nn\n")

        assert result.exit_code == 0, _out(result)
        assert AppConfig.load().notifications.webhook_header_name is None
        assert CredentialService().get_secret(hooks.WEBHOOK_HEADER_VALUE_NAME) is None

    def test_bad_header_name_is_refused(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        result = cli_runner.invoke(app, ["notify", "webhook", "setup", "--header", "Host"])
        assert result.exit_code == 1
        assert "cannot be replaced" in _out(result)

    def test_http_on_the_lan_needs_a_yes(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        url = "http://192.168.1.5:8080/hook"
        result = cli_runner.invoke(app, ["notify", "webhook", "setup"], input=f"{url}\nn\n")
        assert result.exit_code == 1
        assert CredentialService().get_secret(hooks.WEBHOOK_URL_NAME) is None

        result = cli_runner.invoke(app, ["notify", "webhook", "setup"], input=f"{url}\ny\nn\n")
        assert result.exit_code == 0, _out(result)
        assert AppConfig.load().notifications.webhook_allow_http is True
        assert CredentialService().get_secret(hooks.WEBHOOK_URL_NAME) == url

    def test_http_to_the_internet_is_refused(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        result = cli_runner.invoke(
            app, ["notify", "webhook", "setup"], input="http://alerts.example.com/x\n"
        )
        assert result.exit_code == 1
        assert "local network" in _out(result)
        assert CredentialService().get_secret(hooks.WEBHOOK_URL_NAME) is None

    def test_status_never_shows_secrets(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        creds = CredentialService()
        creds.store_secret(hooks.WEBHOOK_URL_NAME, WEBHOOK)
        creds.store_secret(hooks.WEBHOOK_HEADER_VALUE_NAME, "HEADERsecret")
        config = AppConfig.load()
        config.notifications.webhook_enabled = True
        config.notifications.webhook_header_name = "X-Api-Key"
        config.save()
        out = _out(cli_runner.invoke(app, ["notify", "webhook", "status"]))

        assert "fully configured" in out
        assert "X-Api-Key" in out
        assert "WEBHOOKsecretPATH" not in out
        assert "HEADERsecret" not in out

    def test_test_sends_the_payload_and_header(
        self,
        cli_runner: CliRunner,
        saved_config: AppConfig,
        http: FakeHTTP,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import requests

        sent: list[dict] = []
        record = http.post

        def post(url, json=None, **kwargs):
            sent.append(kwargs.get("headers") or {})
            return record(url, json=json, **kwargs)

        monkeypatch.setattr(requests, "post", post)
        creds = CredentialService()
        creds.store_secret(hooks.WEBHOOK_URL_NAME, WEBHOOK)
        creds.store_secret(hooks.WEBHOOK_HEADER_VALUE_NAME, "HEADERsecret")
        config = AppConfig.load()
        config.notifications.webhook_header_name = "X-Api-Key"
        config.save()
        result = cli_runner.invoke(app, ["notify", "webhook", "test"])

        assert result.exit_code == 0, _out(result)
        url, payload = http.posts[0]
        assert url == WEBHOOK
        assert payload["source"] == "pfSentinel"
        assert payload["kind"] == "INFO"
        assert sent[0] == {"X-Api-Key": "HEADERsecret"}


class TestNotifyStatusAndTest:
    def test_status_lists_the_new_channels(
        self, cli_runner: CliRunner, saved_config: AppConfig
    ) -> None:
        CredentialService().store_secret(hooks.DISCORD_URL_NAME, DISCORD)
        config = AppConfig.load()
        config.notifications.discord_enabled = True
        config.save()
        out = _out(cli_runner.invoke(app, ["notify", "status"]))

        assert "Discord: enabled" in out
        assert "Webhook: disabled" in out

    def test_notify_test_reaches_discord_and_webhook(
        self, cli_runner: CliRunner, saved_config: AppConfig, http: FakeHTTP
    ) -> None:
        creds = CredentialService()
        creds.store_secret(hooks.DISCORD_URL_NAME, DISCORD)
        creds.store_secret(hooks.WEBHOOK_URL_NAME, WEBHOOK)
        config = AppConfig.load()
        config.notifications.discord_enabled = True
        config.notifications.webhook_enabled = True
        config.notifications.windows_toast_enabled = False
        config.save()
        result = cli_runner.invoke(app, ["notify", "test"])

        assert result.exit_code == 0, _out(result)
        assert "Discord: sent" in _out(result)
        assert "Webhook: sent" in _out(result)
        assert {u for u, _ in http.posts} == {DISCORD, WEBHOOK}
