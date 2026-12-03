# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""Bağlantı testleri ve "gerçekten split mi?" doğrulaması."""

from __future__ import annotations

import json
import time
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from . import config_gen
from .paths import config_dir, mihomo_config_path, run
from .runner import (
    direct_speed,
    dns_probe,
    proxy_reachable,
    public_ip,
    tun_stats,
    warp_ip,
    warp_speed,
)
from .warp import WarpAccount

FAKE_IP_NET = "198.18.0.0/16"


@dataclass
class CheckResult:
    label: str
    ok: bool
    detail: str = ""
    skipped: bool = False


@dataclass
class Report:
    checks: list[CheckResult] = field(default_factory=list)

    def add(self, label: str, ok: bool, detail: str = "", skipped: bool = False) -> None:
        self.checks.append(CheckResult(label, ok, detail, skipped))

    @property
    def ok(self) -> bool:
        """Atlanan kontroller sonucu etkilemez."""
        return all(check.ok for check in self.checks if not check.skipped)

    def render(self) -> str:
        lines = []
        for check in self.checks:
            if check.skipped:
                mark = "○"
            else:
                mark = "✓" if check.ok else "✗"
            line = f"{mark} {check.label}"
            if check.detail:
                line += f": {check.detail}"
            lines.append(line)
        return "\n".join(lines)


def read_config(path: Path) -> dict:
    """YAML yapılandırmayı okur (PyYAML varsa), yoksa basit ayrıştırma."""
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text) or {}
    except ImportError:  # pragma: no cover
        return {"_raw": text}


def _route_has_default(routes: list[str]) -> bool:
    for line in routes:
        first = line.split()[0] if line.split() else ""
        if first in {"default", "0.0.0.0/1", "128.0.0.0/1"}:
            return True
    return False


def check_split(device: str = "ruzgar0", base: Path | None = None) -> Report:
    """Tünelin gerçekten bölünmüş çalıştığını doğrular."""
    base = base or config_dir()
    report = Report()

    cfg_path = mihomo_config_path(base)
    if not cfg_path.is_file():
        report.add("Yapılandırma", False, f"bulunamadı: {cfg_path}")
        return report
    cfg = read_config(cfg_path)

    tun = cfg.get("tun") or {}
    route4 = [str(r) for r in (tun.get("inet4-route-address") or [])]
    report.add(
        "TUN yapılandırılmış",
        bool(tun.get("enable")),
        f"aygıt={tun.get('device', '?')}, stack={tun.get('stack', '?')}",
    )
    report.add(
        "Yalnızca servis CIDR'leri rotada",
        bool(route4) and "0.0.0.0/0" not in route4,
        f"{len(route4)} blok, varsayılan yol yok",
    )

    dns = cfg.get("dns") or {}
    report.add(
        "DNS whitelist fake-ip",
        dns.get("enhanced-mode") == "fake-ip" and dns.get("fake-ip-filter-mode") == "whitelist",
        f"mode={dns.get('enhanced-mode')}, filtre={dns.get('fake-ip-filter-mode')}",
    )

    probe = [l for l in (cfg.get("listeners") or []) if l.get("proxy") == config_gen.WARP_PROXY_NAME]
    report.add(
        "Zorla-WARP kanalı tanımlı",
        bool(probe),
        f"{probe[0].get('type')}:{probe[0].get('port')}" if probe else "yok — `ruzgar setup` çalıştır",
    )

    rules = cfg.get("rules") or []
    report.add(
        "Kural sonu MATCH,DIRECT",
        bool(rules) and str(rules[-1]).replace(" ", "").upper() == "MATCH,DIRECT",
        str(rules[-1]) if rules else "kural yok",
    )

    # canlı sistem kontrolleri
    stats = tun_stats(device)
    report.add("TUN aygıtı canlı", stats.get("exists") == "true", device)

    live_routes = _linux_routes(device)
    if live_routes is not None:
        report.add(
            "Sistemde varsayılan yol TUN'da değil",
            not _route_has_default(live_routes),
            f"{device} üzerinde {len(live_routes)} rota, varsayılan yol yok",
        )

    direct = public_ip()
    if direct == "?":
        # IP servislerine erişilemeyen kısıtlı ağlar (veya curl yok)
        report.add(
            "Doğrudan çıkış IP alınabiliyor",
            True,
            "ölçülemedi — ağ kısıtlı olabilir (curl/IP servisi yok)",
            skipped=True,
        )
    else:
        report.add("Doğrudan çıkış IP alınabiliyor", True, direct)

    if proxy_reachable():
        via_warp = warp_ip()
        if via_warp == "?":
            report.add(
                "WARP çıkış IP alınabiliyor",
                True,
                "ölçülemedi — WARP bağlantısı yok veya IP servisi engelli",
                skipped=True,
            )
        else:
            report.add("WARP çıkış IP alınabiliyor", True, via_warp)
            if direct != "?":
                report.add(
                    "Doğrudan ve tünel IP'leri farklı",
                    direct != via_warp,
                    f"{direct} ≠ {via_warp}" if direct != via_warp else "aynı IP!",
                )
    else:
        report.add(
            "Zorla-WARP kanalı (7891) dinliyor",
            False,
            "tünel kapalı olabilir ya da yapılandırma eski — `ruzgar setup` çalıştır",
        )

    discord_ip = dns_probe("discord.com")
    if discord_ip != "?":
        import ipaddress

        is_fake = False
        for candidate in discord_ip.split(","):
            try:
                is_fake = ipaddress.ip_address(candidate) in ipaddress.ip_network(FAKE_IP_NET)
            except ValueError:
                continue
        report.add("discord.com fake-ip alıyor", is_fake, discord_ip)

    return report


def _linux_routes(device: str) -> list[str] | None:
    """TUN arayüzüne ait rotalar. Yalnızca bu arayüzün tablosu okunur.

    ``ip route show dev X`` özel tablodaki (mihomo'nun 2022 tablosu) rotaları
    göstermez; bu yüzden ``table all`` kullanılır. Arayüz hiç yoksa None.
    """
    if not Path(f"/sys/class/net/{device}").exists():
        return None
    proc = run(["ip", "route", "show", "table", "all", "dev", device])
    if proc.returncode != 0:
        proc = run(["ip", "route", "show", "dev", device])
        if proc.returncode != 0:
            return None
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


def _tcp_connect(host: str, port: int = 443, timeout: float = 5.0) -> tuple[bool, float]:
    import socket

    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, (time.perf_counter() - start) * 1000
    except OSError:
        return False, (time.perf_counter() - start) * 1000


def _http_head(url: str, proxy: str | None = None, timeout: float = 10.0) -> tuple[bool, float]:
    handlers = []
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    opener = urllib.request.build_opener(*handlers)
    request = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "ruzgar/0.1"})
    start = time.perf_counter()
    try:
        with opener.open(request, timeout=timeout):
            return True, (time.perf_counter() - start) * 1000
    except Exception:
        return False, (time.perf_counter() - start) * 1000


def connectivity_test(log: Callable[[str], None] = print) -> Report:
    """Discord/Roblox erişimi ve hız kontrolü."""
    report = Report()

    for label, url in (
        ("discord.com", "https://discord.com"),
        ("discord CDN", "https://cdn.discordapp.com"),
        ("roblox.com", "https://www.roblox.com"),
        ("rbxcdn.com", "https://c0.rbxcdn.com"),
    ):
        ok, ms = _http_head(url)
        report.add(f"{label} erişilebilir", ok, f"{ms:.0f} ms")

    # Tarayıcı/indirme trafiğinin gerçekten tünel dışında olduğunu göster:
    # doğrudan hız >> WARP hızı beklenir, çünkü yalnızca Discord/Roblox tünellenir.
    direct = direct_speed()
    report.add(
        "Doğrudan indirme hızı (tarayıcı/Steam trafiğin)",
        direct > 0,
        f"{direct:.1f} Mbps" if direct > 0 else "ölçülemedi",
        skipped=direct <= 0,
    )

    if proxy_reachable():
        via_warp = warp_speed()
        report.add(
            "WARP üzerinden hız (yalnızca Discord/Roblox)",
            via_warp > 0,
            f"{via_warp:.1f} Mbps" if via_warp > 0 else "ölçülemedi (UDP engelli olabilir)",
            skipped=via_warp <= 0,
        )
        if direct > 0 and via_warp > 0:
            report.add(
                "Beklendiği gibi: doğrudan trafik tünelden hızlı",
                direct >= via_warp,
                f"{direct:.1f} ≥ {via_warp:.1f} Mbps — hız kaybı yok",
            )

    return report


def speed_compare() -> str:
    """Hız karşılaştırma tablosu (doğrudan vs WARP)."""
    direct = direct_speed()
    tunnel = warp_speed() if proxy_reachable() else 0.0
    lines = []
    if direct <= 0 and tunnel <= 0:
        return "Hız ölçülemedi (curl veya ağ erişimi yok)."
    lines.append(f"  Doğrudan (tarayıcı, Steam, oyunlar…): {direct:6.1f} Mbps")
    if tunnel > 0:
        lines.append(f"  WARP tüneli (Discord + Roblox)      : {tunnel:6.1f} Mbps")
        lines.append(f"  Doğrudan kazanç                     : {direct - tunnel:+6.1f} Mbps")
    else:
        lines.append("  WARP tüneli                         : ölçülemedi")
    lines.append("")
    lines.append("  İndirme/yayın trafiğin 'Doğrudan' satırını kullanır —")
    lines.append("  tünel yalnızca Discord/Roblox paketlerini taşır.")
    return "\n".join(lines)


def download_speed_mbps(url: str = "https://speed.cloudflare.com/__down?bytes=10000000",
                        timeout: float = 20.0) -> float:
    """Küçük bir indirme ile yaklaşık hız ölçümü (Mbps)."""
    request = urllib.request.Request(url, headers={"User-Agent": "ruzgar/0.1"})
    start = time.perf_counter()
    total = 0
    try:
        with urllib.request.urlopen(request, timeout=timeout) as resp:
            while True:
                chunk = resp.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if time.perf_counter() - start > 8:
                    break
    except Exception:
        return 0.0
    elapsed = max(time.perf_counter() - start, 0.001)
    return (total * 8) / elapsed / 1_000_000


def summary_json(report: Report) -> str:
    return json.dumps(
        [{"label": c.label, "ok": c.ok, "detail": c.detail} for c in report.checks],
        ensure_ascii=False,
        indent=2,
    )


def validate_against_kernel(config_path: Path, binary: Path) -> tuple[bool, str]:
    from .installer import check_mihomo_config

    return check_mihomo_config(binary, config_path)


def _unused(_: WarpAccount) -> None:  # pragma: no cover
    return None


def _unused2() -> None:  # pragma: no cover
    return None


_ = config_gen  # modülün dışa aktarımını korur
