# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""Cloudflare WARP ücretsiz hesap kaydı.

Akış (wgcf projesinden tersine mühendislikle çıkarıldı):

1. ``POST /v0a5641/reg`` → cihaz kimliği + bearer token + lisans
2. ``GET  /v0a5641/reg/{device_id}`` → WireGuard peer bilgisi
   (public key, endpoint, arayüz adresleri)
3. Bu bilgiler mihomo'nun ``wireguard`` outbound'unda kullanılır.

Not: Cloudflare, WARP API'sinde TLS parmak izine bakabilir. Standart
``urllib`` isteği reddedilirse :class:`WarpError` net bir mesajla yükselir ve
kullanıcıya ``wgcf`` alternatifi önerilir (README'de anlatılıyor).
"""

from __future__ import annotations

import json
import platform
import shutil
import ssl
import subprocess
import time
import urllib.error
import urllib.request
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from .wgcrypto import KeyPair, generate_keypair, public_from_private

API_BASE = "https://api.cloudflareclient.com"
API_VERSION = "v0a5641"
USER_AGENT = "1.1.1.1/6.38.9-5641 (Android 16.0.0)"
CLIENT_VERSION = "a-6.38.9-5641"
DEFAULT_ENDPOINT_PORT = 2408

# WARP'ın kullandığı sabit DNS sunucuları (tünel içinde sorgulanır)
WARP_DNS_V4 = ["1.1.1.1", "1.0.0.1"]
WARP_DNS_V6 = ["2606:4700:4700::1111", "2606:4700:4700::1001"]

# Cloudflare'in WireGuard endpoint adresi (peer.host boş dönerse yedek)
FALLBACK_ENDPOINT = "engage.cloudflareclient.com"


class WarpError(RuntimeError):
    """WARP API'si ile konuşurken oluşan hata."""


@dataclass
class WarpPeer:
    """WireGuard sunucu tarafı."""

    public_key: str
    endpoint: str = FALLBACK_ENDPOINT
    port: int = DEFAULT_ENDPOINT_PORT


@dataclass
class WarpAccount:
    """Kayıtlı WARP cihazı — mihomo wireguard outbound'una dönüştürülebilir."""

    private_key: str
    public_key: str
    address_v4: str
    address_v6: str
    peer: WarpPeer
    device_id: str
    access_token: str
    license_key: str = ""
    account_type: str = "free"
    warp_plus: bool = False
    created_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat(timespec="seconds")
    )

    # -- yardımcılar ------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "WarpAccount":
        peer = data.get("peer") or {}
        return cls(
            private_key=data["private_key"],
            public_key=data.get("public_key") or public_from_private(data["private_key"]),
            address_v4=data["address_v4"],
            address_v6=data.get("address_v6", ""),
            peer=WarpPeer(
                public_key=peer["public_key"],
                endpoint=peer.get("endpoint", FALLBACK_ENDPOINT),
                port=int(peer.get("port", DEFAULT_ENDPOINT_PORT)),
            ),
            device_id=data.get("device_id", ""),
            access_token=data.get("access_token", ""),
            license_key=data.get("license_key", ""),
            account_type=data.get("account_type", "free"),
            warp_plus=bool(data.get("warp_plus", False)),
            created_at=data.get("created_at", ""),
        )


def _default_model() -> str:
    """WARP panelinde görünecek cihaz modeli."""
    system = platform.system()
    if system == "Linux":
        return "PC"
    return "PC"


def _timestamp() -> str:
    now = datetime.now(timezone.utc)
    # RFC3339 nano benzeri: 2026-11-29T10:00:00.123456789Z
    return now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond:06d}000Z"


class WarpClient:
    """WARP API'sinin küçük, senkron bir istemcisi."""

    def __init__(
        self,
        timeout: float = 20.0,
        api_base: str = API_BASE,
        transport: str = "auto",
    ) -> None:
        # transport: "urllib" | "curl" | "auto" (urllib başarısızsa curl'e düşer)
        self.timeout = timeout
        self.api_base = api_base.rstrip("/")
        self.transport = transport

    # -- HTTP -------------------------------------------------------------
    def _headers(self, token: str | None = None) -> dict[str, str]:
        headers = {
            "User-Agent": USER_AGENT,
            "CF-Client-Version": CLIENT_VERSION,
            "Accept": "application/json",
            "Content-Type": "application/json; charset=UTF-8",
            "Connection": "Keep-Alive",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
        token: str | None = None,
    ) -> dict[str, Any]:
        url = f"{self.api_base}/{API_VERSION}{path}"
        body = None
        if payload is not None:
            body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url, data=body, headers=self._headers(token), method=method
        )
        if self.transport == "curl":
            return self._request_curl(method, url, body, token)

        context = ssl.create_default_context()
        try:
            with urllib.request.urlopen(request, timeout=self.timeout, context=context) as resp:
                raw = resp.read()
        except urllib.error.HTTPError as exc:  # pragma: no cover - canlı API
            detail = exc.read().decode("utf-8", "replace")[:400]
            raise WarpError(
                f"WARP API {method} {path} → HTTP {exc.code}: {detail}"
            ) from exc
        except (urllib.error.URLError, ssl.SSLError, TimeoutError) as exc:  # pragma: no cover
            if self.transport == "auto" and _have_curl():
                # Cloudflare TLS parmak izine bakıyor olabilir; curl'ün
                # ClientHello'su ile bir kez daha dene.
                return self._request_curl(method, url, body, token)
            raise WarpError(
                "WARP API'sine ulaşılamadı "
                f"({exc}). Ağ/TLS engeli olabilir; README'deki 'wgcf yedeği' bölümüne bak."
            ) from exc
        if not raw:
            return {}
        try:
            return json.loads(raw)
        except json.JSONDecodeError as exc:  # pragma: no cover
            raise WarpError(f"WARP API geçersiz JSON döndürdü: {raw[:200]!r}") from exc

    def _request_curl(
        self, method: str, url: str, body: bytes | None, token: str | None
    ) -> dict[str, Any]:
        """curl ile istek (TLS parmak izi farklı olduğu için yedek yol)."""
        cmd = [
            "curl", "-sS", "-X", method, url,
            "-H", f"User-Agent: {USER_AGENT}",
            "-H", f"CF-Client-Version: {CLIENT_VERSION}",
            "-H", "Accept: application/json",
            "-H", "Content-Type: application/json; charset=UTF-8",
            "-m", str(int(self.timeout)),
            "-w", "\n%{http_code}",
        ]
        if token:
            cmd += ["-H", f"Authorization: Bearer {token}"]
        if body is not None:
            cmd += ["--data-binary", "@-"]
        try:
            proc = subprocess.run(
                cmd, input=body, capture_output=True, timeout=self.timeout + 5
            )
        except (OSError, subprocess.SubprocessError) as exc:  # pragma: no cover
            raise WarpError(f"curl çalıştırılamadı: {exc}") from exc
        if proc.returncode != 0:
            raise WarpError(
                "WARP API'sine curl ile de ulaşılamadı: "
                + proc.stderr.decode("utf-8", "replace").strip()[:300]
            )
        output = proc.stdout.decode("utf-8", "replace")
        payload, _, status = output.rpartition("\n")
        if not status.strip().isdigit():
            raise WarpError(f"curl beklenmeyen çıktı verdi: {output[:200]!r}")
        code = int(status.strip())
        if code >= 400:
            raise WarpError(f"WARP API HTTP {code}: {payload[:400]}")
        if not payload.strip():
            return {}
        try:
            return json.loads(payload)
        except json.JSONDecodeError as exc:
            raise WarpError(f"WARP API geçersiz JSON: {payload[:200]!r}") from exc

    # -- akış -------------------------------------------------------------
    def register(self, keypair: KeyPair | None = None, model: str | None = None) -> WarpAccount:
        """Yeni bir ücretsiz WARP cihazı kaydeder ve tünel bilgilerini döndürür."""
        keys = keypair or generate_keypair()
        payload = {
            "key": keys.public_key,
            "install_id": "",
            "fcm_token": "",
            "locale": "en_US",
            "model": model or _default_model(),
            "tos": _timestamp(),
            "serial_number": "",
            "os_version": "16.0.0",
            "key_type": "curve25519",
            "tunnel_type": "wireguard",
        }
        device = self._request("POST", "/reg", payload)
        device_id = device.get("id") or ""
        token = device.get("token") or ""
        if not device_id or not token:
            raise WarpError(f"Kayıt yanıtı eksik: {json.dumps(device)[:300]}")

        account = device.get("account") or {}
        peer = self._peer_from_registration(device)
        address_v4, address_v6 = self._addresses_from_registration(device)

        return WarpAccount(
            private_key=keys.private_key,
            public_key=keys.public_key,
            address_v4=address_v4,
            address_v6=address_v6,
            peer=peer,
            device_id=device_id,
            access_token=token,
            license_key=account.get("license") or "",
            account_type=account.get("account_type") or "free",
            warp_plus=bool(account.get("warp_plus", False)),
        )

    def refresh(self, account: WarpAccount) -> WarpAccount:
        """Mevcut cihazın peer bilgilerini API'den tazeler."""
        device = self._request("GET", f"/reg/{account.device_id}", token=account.access_token)
        peer = self._peer_from_registration(device)
        address_v4, address_v6 = self._addresses_from_registration(device)
        account.peer = peer
        if address_v4:
            account.address_v4 = address_v4
        if address_v6:
            account.address_v6 = address_v6
        return account

    # -- ayrıştırma -------------------------------------------------------
    @staticmethod
    def _peer_from_registration(device: dict[str, Any]) -> WarpPeer:
        config = device.get("config") or {}
        peers = config.get("peers") or []
        if not peers:
            raise WarpError("WARP yanıtında WireGuard peer bilgisi yok")
        peer = peers[0]
        endpoint_cfg = peer.get("endpoint") or {}
        # port listesi: ilk eleman tercih edilir (wgcf ile aynı davranış)
        ports = [int(p) for p in (endpoint_cfg.get("ports") or []) if str(p).isdigit()]
        port = ports[0] if ports else DEFAULT_ENDPOINT_PORT

        host = endpoint_cfg.get("host") or endpoint_cfg.get("v4") or endpoint_cfg.get("v6") or ""
        if host:
            # host "1.2.3.4:2408" biçiminde gelebilir
            if host.count(":") == 1:
                candidate_host, _, port_str = host.partition(":")
                if port_str.isdigit():
                    return WarpPeer(peer.get("public_key", ""), candidate_host, int(port_str))
            return WarpPeer(peer.get("public_key", ""), host, port)
        return WarpPeer(peer.get("public_key", ""), FALLBACK_ENDPOINT, port)

    @staticmethod
    def _addresses_from_registration(device: dict[str, Any]) -> tuple[str, str]:
        config = device.get("config") or {}
        interface = config.get("interface") or {}
        addresses = interface.get("addresses") or {}
        v4 = addresses.get("v4") or ""
        v6 = addresses.get("v6") or ""
        if v4 and "/" not in v4:
            v4 += "/32"
        if v6 and "/" not in v6:
            v6 += "/128"
        return v4, v6


def _have_curl() -> bool:
    return shutil.which("curl") is not None


def account_exists(path) -> bool:
    from pathlib import Path

    return Path(path).is_file()


def new_install_id() -> str:
    return str(uuid.uuid4())


def _sleep(seconds: float) -> None:  # pragma: no cover - testlerde monkeypatch
    time.sleep(seconds)
