# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""WARP API istemcisi testleri — ağa çıkmadan, sahte yanıtlarla."""

from __future__ import annotations

import json

import pytest

from ruzgar.warp import (
    API_VERSION,
    DEFAULT_ENDPOINT_PORT,
    FALLBACK_ENDPOINT,
    WarpAccount,
    WarpClient,
    WarpError,
    WarpPeer,
)
from ruzgar.wgcrypto import generate_keypair, is_valid_key, public_from_private


@pytest.fixture()
def keypair():
    return generate_keypair()


REGISTER_RESPONSE = {
    "id": "device-123",
    "token": "bearer-token-abc",
    "key_type": "curve25519",
    "tunnel_type": "wireguard",
    "account": {
        "license": "LICENSE-KEY",
        "account_type": "free",
        "warp_plus": False,
    },
    "config": {
        "interface": {"addresses": {"v4": "172.16.0.2", "v6": "2606:4700:110::1"}},
        "peers": [
            {
                "public_key": "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
                "endpoint": {"host": "", "v4": "162.159.192.1", "ports": [2408, 500, 1701]},
            }
        ],
    },
}


class FakeClient(WarpClient):
    """HTTP katmanını taklit eden istemci."""

    def __init__(self, register_response, source_device=None, **kwargs):
        super().__init__(**kwargs)
        self.register_response = register_response
        self.source_device = source_device or register_response
        self.calls: list[tuple[str, str, dict | None]] = []

    def _request(self, method, path, payload=None, token=None):  # type: ignore[override]
        self.calls.append((method, path, payload))
        if method == "POST":
            return self.register_response
        return self.source_device


def test_keys_are_valid():
    keys = generate_keypair()
    assert is_valid_key(keys.private_key)
    assert is_valid_key(keys.public_key)
    assert public_from_private(keys.private_key) == keys.public_key
    assert len(keys.private_key) == 44


def test_register_uses_expected_path_and_payload(keypair):
    client = FakeClient(REGISTER_RESPONSE)
    account = client.register(keypair=keypair, model="PC")

    method, path, payload = client.calls[0]
    assert method == "POST"
    assert path == "/reg"
    assert payload["key"] == keypair.public_key
    assert payload["key_type"] == "curve25519"
    assert payload["tunnel_type"] == "wireguard"
    assert payload["install_id"] == ""
    assert payload["serial_number"] == ""
    assert payload["os_version"] == "16.0.0"
    assert payload["locale"] == "en_US"
    assert payload["model"] == "PC"
    # tos bir RFC3339 zaman damgası olmalı
    assert payload["tos"].endswith("Z") and "T" in payload["tos"]


def test_register_parses_account(keypair):
    account = FakeClient(REGISTER_RESPONSE).register(keypair=keypair)
    assert isinstance(account, WarpAccount)
    assert account.device_id == "device-123"
    assert account.access_token == "bearer-token-abc"
    assert account.license_key == "LICENSE-KEY"
    assert account.address_v4 == "172.16.0.2/32"
    assert account.address_v6 == "2606:4700:110::1/128"
    assert account.peer.public_key == REGISTER_RESPONSE["config"]["peers"][0]["public_key"]
    assert account.peer.endpoint == "162.159.192.1"
    assert account.peer.port == 2408


def test_register_uses_first_port(keypair):
    response = json.loads(json.dumps(REGISTER_RESPONSE))
    response["config"]["peers"][0]["endpoint"]["ports"] = [500, 2408]
    account = FakeClient(response).register(keypair=keypair)
    assert account.peer.port == 500


def test_endpoint_host_with_port_is_parsed(keypair):
    response = json.loads(json.dumps(REGISTER_RESPONSE))
    response["config"]["peers"][0]["endpoint"] = {"host": "engage.cloudflareclient.com:2408"}
    account = FakeClient(response).register(keypair=keypair)
    assert account.peer.endpoint == "engage.cloudflareclient.com"
    assert account.peer.port == 2408


def test_endpoint_falls_back_when_empty(keypair):
    response = json.loads(json.dumps(REGISTER_RESPONSE))
    response["config"]["peers"][0]["endpoint"] = {"host": "", "v4": "", "v6": ""}
    account = FakeClient(response).register(keypair=keypair)
    assert account.peer.endpoint == FALLBACK_ENDPOINT
    assert account.peer.port == DEFAULT_ENDPOINT_PORT


def test_register_without_peer_raises(keypair):
    response = json.loads(json.dumps(REGISTER_RESPONSE))
    response["config"]["peers"] = []
    with pytest.raises(WarpError, match="peer"):
        FakeClient(response).register(keypair=keypair)


def test_register_without_token_raises(keypair):
    response = json.loads(json.dumps(REGISTER_RESPONSE))
    del response["token"]
    with pytest.raises(WarpError, match="eksik"):
        FakeClient(response).register(keypair=keypair)


def test_account_roundtrip(keypair):
    account = FakeClient(REGISTER_RESPONSE).register(keypair=keypair)
    restored = WarpAccount.from_dict(json.loads(json.dumps(account.to_dict())))
    assert restored == account


def test_refresh_updates_peer(keypair):
    account = FakeClient(REGISTER_RESPONSE).register(keypair=keypair)
    updated = json.loads(json.dumps(REGISTER_RESPONSE))
    updated["config"]["peers"][0]["endpoint"] = {"host": "new.example:9000"}
    client = FakeClient(REGISTER_RESPONSE, source_device=updated)
    client.refresh(account)
    assert account.peer.endpoint == "new.example"
    assert account.peer.port == 9000
    assert client.calls[-1][0] == "GET"
    assert client.calls[-1][1] == "/reg/device-123"


def test_headers_match_android_client():
    client = WarpClient()
    headers = client._headers("tok")
    assert headers["User-Agent"].startswith("1.1.1.1/")
    assert headers["CF-Client-Version"].startswith("a-")
    assert headers["Authorization"] == "Bearer tok"
    assert "charset=UTF-8" in headers["Content-Type"]


def test_api_version_is_pinned():
    assert API_VERSION == "v0a5641"
    assert WarpPeer("k").port == DEFAULT_ENDPOINT_PORT


def test_curl_transport_parses_response(monkeypatch):
    """curl yedeği: HTTP kodu ve JSON gövdesi ayrıştırılmalı."""
    import subprocess

    payload = json.dumps({"id": "x", "token": "y"}).encode()

    class Proc:
        returncode = 0
        stdout = payload + b"\n200"
        stderr = b""

    captured = {}

    def fake_run(cmd, input=None, capture_output=True, timeout=None):
        captured["cmd"] = cmd
        captured["input"] = input
        return Proc()

    monkeypatch.setattr(subprocess, "run", fake_run)
    client = WarpClient(transport="curl")
    result = client._request("POST", "/reg", {"key": "abc"})
    assert result == {"id": "x", "token": "y"}
    assert "--data-binary" in captured["cmd"]
    assert captured["input"] == b'{"key": "abc"}'
    assert any("User-Agent: 1.1.1.1/" in part for part in captured["cmd"])


def test_curl_transport_raises_on_http_error(monkeypatch):
    import subprocess

    class Proc:
        returncode = 0
        stdout = b'{"error":"nope"}\n429'
        stderr = b""

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Proc())
    with pytest.raises(WarpError, match="HTTP 429"):
        WarpClient(transport="curl")._request("GET", "/reg/x")


def test_curl_transport_raises_on_curl_failure(monkeypatch):
    import subprocess

    class Proc:
        returncode = 7
        stdout = b""
        stderr = b"Failed to connect"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Proc())
    with pytest.raises(WarpError, match="curl ile de"):
        WarpClient(transport="curl")._request("GET", "/reg/x")


def test_auto_transport_falls_back_to_curl(monkeypatch):
    """urllib TLS'te düşerse curl yolu denenmeli."""
    client = WarpClient()
    called = {}

    def boom(*_a, **_kw):
        raise WarpError("curl denendi")

    def failing_urlopen(*_a, **_kw):
        raise __import__("urllib.error", fromlist=["URLError"]).URLError("tls eof")

    monkeypatch.setattr("urllib.request.urlopen", failing_urlopen)
    monkeypatch.setattr(client, "_request_curl", boom)
    with pytest.raises(WarpError, match="curl denendi"):
        client._request("GET", "/reg/x")
