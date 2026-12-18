"""`pfs notify webhook` end to end, with a real HTTP receiver on 127.0.0.1.

The receiver is plain http on the loopback address, so this also covers
the "plain http only on the LAN, only when allowed" path of setup.
"""

from __future__ import annotations

import json
import secrets
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from typer.testing import CliRunner

from pfsentinel.cli.app import app
from pfsentinel.models.config import AppConfig
from pfsentinel.services.credentials import CredentialService
from pfsentinel.services.notifications import AlertKind, NotificationService

pytestmark = pytest.mark.e2e

TOKEN = secrets.token_urlsafe(16)


class _Receiver(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Handler)
        self.requests: list[tuple[str, dict[str, str], dict]] = []
        self.status = 204


class _Handler(BaseHTTPRequestHandler):
    server: _Receiver

    def do_POST(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        self.server.requests.append((self.path, dict(self.headers), body))
        self.send_response(self.server.status)
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def receiver() -> Iterator[_Receiver]:
    server = _Receiver()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


def _output(result) -> str:
    return (result.stdout or "") + (result.stderr or "")


def test_setup_test_and_alert(cli_runner: CliRunner, e2e_home: Path, receiver: _Receiver) -> None:
    url = f"http://127.0.0.1:{receiver.server_address[1]}/hook/{TOKEN}"
    result = cli_runner.invoke(
        app,
        ["notify", "webhook", "setup", "--header", "X-Api-Key"],
        # URL, allow plain http, header value, send a test now.
        input=f"{url}\ny\n{TOKEN}-header\ny\n",
    )
    assert result.exit_code == 0, _output(result)
    assert "Test message sent" in _output(result)
    assert TOKEN not in _output(result)
    assert TOKEN not in (e2e_home / ".pfsentinel" / "config.json").read_text(encoding="utf-8")

    path, headers, body = receiver.requests[0]
    assert path == f"/hook/{TOKEN}"
    assert headers["X-Api-Key"] == f"{TOKEN}-header"
    assert headers["Content-Type"] == "application/json"
    assert body["source"] == "pfSentinel"
    assert body["kind"] == "INFO"

    config = AppConfig.load()
    svc = NotificationService(config.notifications, CredentialService())
    results = svc.alert(
        AlertKind.SECOND_COPY_FAILED, "pfSentinel - Second copy failed", "Device: fw1\nx"
    )
    assert results["Webhook"] is None
    body = receiver.requests[1][2]
    assert (body["kind"], body["event_id"], body["level"], body["device"]) == (
        "SECOND_COPY_FAILED",
        1005,
        "error",
        "fw1",
    )


def test_a_failing_receiver_is_reported_without_the_url(
    cli_runner: CliRunner, e2e_home: Path, receiver: _Receiver
) -> None:
    url = f"http://127.0.0.1:{receiver.server_address[1]}/hook/{TOKEN}"
    result = cli_runner.invoke(app, ["notify", "webhook", "setup"], input=f"{url}\ny\nn\n")
    assert result.exit_code == 0, _output(result)

    receiver.status = 500
    result = cli_runner.invoke(app, ["notify", "webhook", "test"])
    assert result.exit_code == 1
    assert "HTTP 500" in _output(result)
    assert TOKEN not in _output(result)

    receiver.shutdown()
    receiver.server_close()
    result = cli_runner.invoke(app, ["notify", "webhook", "test"])
    assert result.exit_code == 1
    assert TOKEN not in _output(result)
