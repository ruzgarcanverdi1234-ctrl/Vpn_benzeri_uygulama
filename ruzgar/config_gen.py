# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""mihomo (Clash.Meta) yapılandırması üretimi.

Temel fikir — **bölünmüş tünel (split tunneling)**:

* TUN arayüzü yalnızca Discord/Roblox CIDR'leri için varsayılan yol olarak
  kurulur (``inet4-route-address``). Diğer tüm trafiğin yolu hiç değişmez,
  dolayısıyla hız kaybı olmaz.
* DNS tarafında ``fake-ip`` + ``fake-ip-filter-mode: whitelist`` kullanılır:
  yalnızca Discord/Roblox alan adları sahte IP alır ve TUN'a girer; geri kalan
  alan adları **gerçek IP** ile doğrudan çözülür (tek bir paket bile tünele
  girmez).
* Kural seti güvenlik ağı olarak kalır: TUN'a giren bir bağlantı bile
  eşleşmezse kural ``DIRECT``'e düşer.
"""

from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

from .warp import WARP_DNS_V4, WARP_DNS_V6, WarpAccount

DATA_DIR = Path(__file__).parent / "data"

WARP_PROXY_NAME = "warp"
FAKE_IP_RANGE = "198.18.0.1/16"
FAKE_IP_RANGE6 = "fdfe:dcba:9876::1/64"
PROXY_GROUP = "RUZGAR"


class ConfigError(ValueError):
    """Geçersiz kullanıcı girdisi / yapılandırma."""


@dataclass
class TunnelOptions:
    """Kullanıcıya açık ayarlar."""

    #: Tünel bu servisler için açılır
    services: tuple[str, ...] = ("discord", "roblox")
    #: ek alan adları (son ek eşleşmesi), ör. "ornek.com"
    extra_domains: list[str] = field(default_factory=list)
    #: ek CIDR'ler, ör. "1.2.3.0/24"
    extra_cidrs: list[str] = field(default_factory=list)
    #: DNS: doğrudan gidenler için sistem/özel DNS (boşsa sistem DNS'i)
    direct_dns: list[str] = field(default_factory=list)
    #: Yerel DNS dinleme adresi (127.0.0.1 üzerinde ayrı port)
    dns_listen: str = "127.0.0.1:1053"
    mixed_port: int = 7890
    #: "Zorla WARP" kanalı: kuralları atlayıp her şeyi tünele sokan SOCKS portu.
    #: Doğrulama ve hız karşılaştırması bu portu kullanır.
    warp_probe_port: int = 7891
    #: WARP endpoint portu (varsayılan 2408; bazı ağlar bunu engeller)
    warp_port: int | None = None
    #: TUN arayüz adı
    device: str = "ruzgar0"
    #: TUN MTU — WARP için 1280 güvenli
    mtu: int = 1280
    #: Kural setlerini harici dosyadan mı yoksa gömülü veriden mi okuyalım
    rule_sets: bool = False
    log_level: str = "warning"
    #: TUN trafiğini sadece belirli kullanıcılar için yakala (uid)
    include_uids: list[int] = field(default_factory=list)

    def validate(self) -> None:
        for service in self.services:
            if service not in KNOWN_SERVICES:
                raise ConfigError(
                    f"bilinmeyen servis: {service!r} (seçenekler: {', '.join(KNOWN_SERVICES)})"
                )
        if not self.services and not self.extra_domains and not self.extra_cidrs:
            raise ConfigError("en az bir servis, alan adı veya CIDR belirtilmeli")
        for domain in self.extra_domains:
            if not domain or "/" in domain or " " in domain:
                raise ConfigError(f"geçersiz alan adı: {domain!r}")
        for cidr in self.extra_cidrs:
            try:
                ipaddress.ip_network(cidr, strict=False)
            except ValueError as exc:
                raise ConfigError(f"geçersiz CIDR: {cidr!r}") from exc
        if not (0 < self.mtu <= 1500):
            raise ConfigError("MTU 1-1500 arasında olmalı")
        for uid in self.include_uids:
            if uid < 0:
                raise ConfigError("uid negatif olamaz")
        for port_name, port in (
            ("mixed_port", self.mixed_port),
            ("warp_probe_port", self.warp_probe_port),
        ):
            if not (0 < port < 65536):
                raise ConfigError(f"{port_name} geçersiz: {port}")
        if self.mixed_port == self.warp_probe_port:
            raise ConfigError("mixed_port ve warp_probe_port aynı olamaz")


KNOWN_SERVICES = ("discord", "roblox")


def _load_json(path: Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        return json.load(handle)


def load_service_domains(service: str) -> tuple[list[str], list[str]]:
    """(son ekler, anahtar kelimeler) döndürür."""
    if service not in KNOWN_SERVICES:
        raise ConfigError(f"bilinmeyen servis: {service}")
    data = _load_json(DATA_DIR / f"{service}_domains.json")
    return list(data.get("suffix", [])), list(data.get("keyword", []))


def load_service_cidrs(service: str) -> list[str]:
    if service not in KNOWN_SERVICES:
        raise ConfigError(f"bilinmeyen servis: {service}")
    data = _load_json(DATA_DIR / f"{service}_cidr.json")
    return list(data.get("cidr", []))


def collect_domains(opts: TunnelOptions) -> tuple[list[str], list[str]]:
    suffixes: list[str] = []
    keywords: list[str] = []
    for service in opts.services:
        svc_suffix, svc_keywords = load_service_domains(service)
        suffixes.extend(svc_suffix)
        keywords.extend(svc_keywords)
    suffixes.extend(opts.extra_domains)
    # sırayı koruyarak tekilleştir
    return list(dict.fromkeys(suffixes)), list(dict.fromkeys(keywords))


def collect_cidrs(opts: TunnelOptions) -> list[str]:
    cidrs: list[str] = []
    for service in opts.services:
        cidrs.extend(load_service_cidrs(service))
    cidrs.extend(opts.extra_cidrs)
    valid: list[str] = []
    for cidr in cidrs:
        try:
            valid.append(str(ipaddress.ip_network(cidr, strict=False)))
        except ValueError:
            continue
    # normalize + tekilleştir
    return list(dict.fromkeys(valid))


def _split_v4_v6(cidrs: Iterable[str]) -> tuple[list[str], list[str]]:
    v4, v6 = [], []
    for cidr in cidrs:
        net = ipaddress.ip_network(cidr, strict=False)
        (v4 if net.version == 4 else v6).append(str(net))
    return v4, v6


#: /etc/resolv.conf hiç okunamazsa kullanılacak yedek resolver'lar
FALLBACK_DIRECT_DNS = ["8.8.8.8", "1.1.1.1"]

#: systemd-resolved stub adresi — mihomo bunu kullanamaz, gerçek upstream gerekir
_SYSTEMD_STUB = {"127.0.0.53", "127.0.0.54", "127.0.0.1"}

RESOLV_CONF = "/etc/resolv.conf"


def detect_system_dns(resolv_conf: str = RESOLV_CONF) -> list[str]:
    """Sistemin gerçek DNS sunucularını bulur.

    ``system://`` mihomo'da systemd-resolved/D-Bus üzerinden çalışır ve her
    ortamda /etc/resolv.conf'u okumaz (sandbox testinde 1.1.1.1'e düştüğü
    görüldü). Bu yüzden adresleri kendimiz okuyup açıkça yazıyoruz.
    """
    servers: list[str] = []
    try:
        with open(resolv_conf, encoding="utf-8", errors="replace") as handle:
            for line in handle:
                line = line.strip()
                if not line or line[0] in "#;":
                    continue
                parts = line.split()
                if len(parts) >= 2 and parts[0].lower() == "nameserver":
                    address = parts[1].split("%")[0]
                    if address and address not in servers:
                        servers.append(address)
    except OSError:
        return list(FALLBACK_DIRECT_DNS)

    # systemd-resolved stub'ı gerçek upstream değildir; kullanılamaz
    usable = [s for s in servers if s not in _SYSTEMD_STUB]
    if not usable:
        return list(FALLBACK_DIRECT_DNS)
    return usable[:4]


def _merge_direct_dns(opts: TunnelOptions) -> list[str]:
    """Doğrudan (tünel dışı) sorgular için kullanılacak resolver'lar."""
    if opts.direct_dns:
        return list(opts.direct_dns)
    return detect_system_dns()


def build_warp_proxy(account: WarpAccount, opts: TunnelOptions) -> dict[str, Any]:
    proxy: dict[str, Any] = {
        "name": WARP_PROXY_NAME,
        "type": "wireguard",
        "server": account.peer.endpoint,
        "port": opts.warp_port or account.peer.port,
        "ip": account.address_v4,
        "private-key": account.private_key,
        "public-key": account.peer.public_key,
        "udp": True,
        "mtu": opts.mtu,
        "persistent-keepalive": 25,
        "remote-dns-resolve": True,
        "dns": WARP_DNS_V4,
        "allowed-ips": ["0.0.0.0/0", "::/0"],
    }
    if account.address_v6:
        proxy["ipv6"] = account.address_v6
        proxy["dns"] = WARP_DNS_V4 + WARP_DNS_V6
    return proxy


def build_rules(
    opts: TunnelOptions,
    *,
    rule_set_mode: bool = False,
) -> list[str]:
    """Kural listesi. İlk eşleşen kazanır.

    Kural setleri kullanılmıyorsa alan adları/CIDR'ler doğrudan gömülür —
    mihomo bunu destekler, tek dosya ile çalışır.
    """
    rules: list[str] = []

    # 0) Yerel/özel ağlar ve DNS asla tünele girmez
    rules.extend(
        [
            "DOMAIN-SUFFIX,local,DIRECT",
            "DOMAIN-SUFFIX,localhost,DIRECT",
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
        ]
    )

    if rule_set_mode:
        # kural dosyaları rule-providers üzerinden gelir
        for service in opts.services:
            rules.append(f"RULE-SET,{service},DIRECT")
        rules.append("MATCH,DIRECT")
        return rules

    # 1) Discord/Roblox alan adları → bunlar fake-ip alır ve TUN'a girer
    for service in opts.services:
        suffixes, keywords = load_service_domains(service)
        for domain in suffixes:
            rules.append(f"DOMAIN-SUFFIX,{domain},{WARP_PROXY_NAME}")
        for keyword in keywords:
            rules.append(f"DOMAIN-KEYWORD,{keyword},{WARP_PROXY_NAME}")

    for domain in opts.extra_domains:
        rules.append(f"DOMAIN-SUFFIX,{domain},{WARP_PROXY_NAME}")

    # 2) Servis CIDR'leri
    for cidr in collect_cidrs(opts):
        net = ipaddress.ip_network(cidr, strict=False)
        rule_type = "IP-CIDR" if net.version == 4 else "IP-CIDR6"
        rules.append(f"{rule_type},{cidr},{WARP_PROXY_NAME},no-resolve")

    # 3) Geri kalan her şey doğrudan — tam hız
    rules.append("MATCH,DIRECT")
    return rules


def build_config(account: WarpAccount, opts: TunnelOptions) -> dict[str, Any]:
    """mihomo ``config.yaml`` içeriğini sözlük olarak üretir."""
    opts.validate()
    cidrs = collect_cidrs(opts)
    v4_cidrs, v6_cidrs = _split_v4_v6(cidrs)

    suffixes, keywords = collect_domains(opts)

    # fake-ip filtresi: SADECE bu alan adları sahte IP alır (whitelist).
    # Not: mihomo "*.foo" / "+.foo" biçimlerini kabul eder; "*foo*" gibi
    # etiket ortası joker geçersizdir — anahtar kelimeler kural tarafında kalır.
    fake_ip_filter = [f"+.{suffix}" for suffix in suffixes]
    if opts.extra_domains:
        fake_ip_filter.extend(f"+.{d}" for d in opts.extra_domains)

    # FAKE-IP ARALIĞI ROTAYA DAHİL EDİLMELİ: aksi halde sahte IP'ler
    # TUN'a yönlenmez ve Discord/Roblox trafiği hiç tünele girmez.
    # Tünel dışı çözümleme için kullanılacak DNS sunucuları
    direct_dns = _merge_direct_dns(opts)

    route_cidrs = list(v4_cidrs)
    fake_ip_net = str(ipaddress.ip_network(FAKE_IP_RANGE, strict=False))
    if fake_ip_net not in route_cidrs:
        route_cidrs.append(fake_ip_net)
    # IPv6 yalnızca tünelin bir v6 adresi varsa yönlendirilir; aksi halde
    # v6 trafiği tünelde çıkışsız kalır (bağlantı kopmalarına yol açar).
    route6_cidrs: list[str] = []
    if account.address_v6:
        route6_cidrs = list(v6_cidrs)
        fake_ip_net6 = str(ipaddress.ip_network(FAKE_IP_RANGE6, strict=False))
        if fake_ip_net6 not in route6_cidrs:
            route6_cidrs.append(fake_ip_net6)

    tun: dict[str, Any] = {
        "enable": True,
        "device": opts.device,
        "stack": "mixed",
        "auto-route": True,
        "auto-detect-interface": True,
        "mtu": opts.mtu,
        # DNS'i kendi resolver'ımıza yönlendir (yalnızca TUN üzerinden gelen)
        "dns-hijack": ["any:53", "tcp://any:53"],
        "dns-mode": "hijack",
        # !!! SPLIT TUNNEL'IN KALBİ !!!
        # Yalnızca bu CIDR'ler TUN arayüzüne yönlendirilir. Diğer tüm
        # trafik işletim sisteminin normal yoluyla, tam hızda gider.
        "inet4-route-address": route_cidrs,
        "route-exclude-address": [],
    }
    if route6_cidrs:
        tun["inet6-route-address"] = route6_cidrs
    if opts.include_uids:
        tun["include-uid"] = list(opts.include_uids)

    config: dict[str, Any] = {
        "mixed-port": opts.mixed_port,
        "allow-lan": False,
        "bind-address": "127.0.0.1",
        "mode": "rule",
        "log-level": opts.log_level,
        "ipv6": bool(route6_cidrs),
        "unified-delay": True,
        "find-process-mode": "off",
        "profile": {"store-selected": True, "store-fake-ip": True},
        "sniffer": {
            "enable": True,
            "force-dns-mapping": True,
            "parse-pure-ip": True,
            "override-destination": False,
            "sniff": {
                "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
                "TLS": {"ports": [443, 8443]},
                "QUIC": {"ports": [443, 8443]},
            },
        },
        "dns": {
            "enable": True,
            "listen": opts.dns_listen,
            "ipv6": bool(route6_cidrs),
            # KURALA GÖRE ÇÖZÜMLEME KAPALI: DNS sorguları asla tünele sapmaz.
            # Discord/Roblox zaten fake-ip aldığı için hiç sorgulanmaz;
            # diğer tüm alan adları ISS DNS'i ile doğrudan, tam hızda çözülür.
            "respect-rules": False,
            "use-hosts": True,
            "use-system-hosts": True,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": FAKE_IP_RANGE,
            "fake-ip-range6": FAKE_IP_RANGE6,
            # Whitelist: SADECE listelenen alan adları sahte IP alır.
            # Diğerleri gerçek IP ile doğrudan gider → hız kaybı yok.
            "fake-ip-filter-mode": "whitelist",
            "fake-ip-filter": fake_ip_filter,
            # Tünel dışı alan adları sistem DNS'i ile çözülür.
            "nameserver": direct_dns,
            "default-nameserver": direct_dns,
            # WARP endpoint'i (engage.cloudflareclient.com) doğrudan çözülmeli.
            "proxy-server-nameserver": direct_dns,
            "direct-nameserver": direct_dns,
        },
        "tun": tun,
        # Kurallardan bağımsız "zorla WARP" kanalı. Yalnızca 127.0.0.1'de
        # dinler; doğrulama/test ve hız karşılaştırması bunu kullanır.
        "listeners": [
            {
                "name": "warp-probe",
                "type": "socks",
                "listen": "127.0.0.1",
                "port": opts.warp_probe_port,
                "udp": True,
                # metadata.SpecialProxy: kural değerlendirmesini tamamen atlar
                "proxy": WARP_PROXY_NAME,
            }
        ],
        "proxies": [build_warp_proxy(account, opts)],
        "proxy-groups": [
            {
                "name": PROXY_GROUP,
                "type": "select",
                "proxies": [WARP_PROXY_NAME, "DIRECT"],
            }
        ],
        "rules": build_rules(opts),
    }

    if opts.rule_sets:
        config["rule-providers"] = build_rule_providers(opts)
        config["rules"] = build_rules(opts, rule_set_mode=True)
        # rule-set bulunamazsa DIREKT kuralına düşmesin: yine DIRECT'e düşer,
        # ama isimler doğru olsun diye servis adlarını kullanıyoruz
        config["rules"] = [
            f"RULE-SET,{service},{WARP_PROXY_NAME}" for service in opts.services
        ] + ["MATCH,DIRECT"]

    return config


def build_rule_providers(opts: TunnelOptions) -> dict[str, Any]:
    """Harici kural setleri (mihomo ``rule-set`` biçimi)."""
    providers: dict[str, Any] = {}
    for service in opts.services:
        providers[service] = {
            "type": "file",
            "behavior": "classical",
            "format": "yaml",
            "path": f"./ruleset/{service}.yaml",
        }
    return providers


# --------------------------------------------------------------------------
# YAML çıktısı
# --------------------------------------------------------------------------

def to_yaml(config: dict[str, Any]) -> str:
    """YAML üretimi. ``yaml`` paketi varsa onu kullanır (daha okunur çıktı)."""
    try:
        import yaml  # type: ignore

        class _Dumper(yaml.SafeDumper):
            pass

        def _str_presenter(dumper, data):
            if "\n" in data:
                return dumper.represent_scalar("tag:yaml.org,2002:str", data, style="|")
            return dumper.represent_scalar("tag:yaml.org,2002:str", data)

        _Dumper.add_representer(str, _str_presenter)
        return yaml.dump(
            config,
            Dumper=_Dumper,
            allow_unicode=True,
            sort_keys=False,
            default_flow_style=False,
            width=120,
        )
    except ImportError:  # pragma: no cover - PyYAML kurulu değilse
        return _minimal_yaml(config)


def _minimal_yaml(value: Any, indent: int = 0) -> str:
    """PyYAML yoksa kullanılan küçük YAML yazıcı (mihomo yapılandırması için yeterli)."""
    pad = "  " * indent
    lines: list[str] = []
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)) and item:
                lines.append(f"{pad}{key}:")
                lines.append(_minimal_yaml(item, indent + 1).rstrip("\n"))
            elif isinstance(item, list) and not item:
                lines.append(f"{pad}{key}: []")
            else:
                lines.append(f"{pad}{key}: {_scalar(item)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, (dict, list)):
                nested = _minimal_yaml(item, indent + 1)
                lines.append(f"{pad}- " + nested.lstrip().splitlines()[0])
                rest = nested.lstrip().splitlines()[1:]
                lines.extend(rest)
            else:
                lines.append(f"{pad}- {_scalar(item)}")
    else:
        lines.append(f"{pad}{_scalar(value)}")
    return "\n".join(lines) + "\n"


def _scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    if isinstance(value, (int, float)):
        return str(value)
    text = str(value)
    needs_quote = (
        text == ""
        or text.lower() in {"yes", "no", "true", "false", "null", "on", "off"}
        or any(ch in text for ch in ":#{}[],&*?|-<>=!%@`\"'")
        or text != text.strip()
    )
    if needs_quote:
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


# --------------------------------------------------------------------------
# Doğrulama
# --------------------------------------------------------------------------

def validate_config(config: dict[str, Any]) -> list[str]:
    """Üretilen yapılandırmada sık yapılan hataları yakalar.

    mihomo'yu çalıştırmadan önce hızlı ve bağımsız bir kontrol sağlar; asıl
    doğrulama ``mihomo -t -f config.yaml`` ile yapılır.
    """
    errors: list[str] = []
    proxy_names = {p.get("name") for p in config.get("proxies", [])}
    if not proxy_names:
        errors.append("proxies boş")

    tun = config.get("tun") or {}
    if not tun.get("enable"):
        errors.append("tun.enable false — tünel kurulmaz")
    route4 = tun.get("inet4-route-address") or []
    if not route4:
        errors.append(
            "tun.inet4-route-address boş — bölünmüş tünel çalışmaz, tüm trafik "
            "TUN'a gider veya hiçbiri girmez"
        )
    forbidden = {str(ipaddress.ip_network("0.0.0.0/0"))}
    if any(str(n) in forbidden for n in route4):
        errors.append("varsayılan yol (0.0.0.0/0) TUN'a verilmiş — bu tam VPN olur")

    dns = config.get("dns") or {}
    if dns.get("enhanced-mode") != "fake-ip":
        errors.append("dns.enhanced-mode fake-ip olmalı (alan adı bazlı yönlendirme için)")
    if dns.get("fake-ip-filter-mode") != "whitelist":
        errors.append(
            "dns.fake-ip-filter-mode whitelist olmalı — aksi halde tüm alan adları "
            "sahte IP alır ve tünele girer"
        )

    probe = [l for l in (config.get("listeners") or []) if l.get("name") == "warp-probe"]
    if not probe:
        errors.append("zorla-WARP kanalı (listeners/warp-probe) yok — doğrulama yapılamaz")
    elif probe[0].get("proxy") not in proxy_names:
        errors.append("warp-probe kanalı tanımsız proxy'ye bağlı")

    rules = config.get("rules") or []
    if not rules or rules[-1].split(",")[0] != "MATCH":
        errors.append("kural listesi MATCH ile bitmeli")

    for rule in rules:
        parts = rule.split(",")
        if len(parts) < 2:
            errors.append(f"bozuk kural: {rule!r}")
            continue
        target = parts[2] if len(parts) >= 3 else parts[1]
        if target and target not in proxy_names | {"DIRECT", "REJECT"} and parts[0] == "MATCH":
            errors.append(f"kural hedefi tanımsız proxy: {target}")
    return errors


def write_config(config: dict[str, Any], path: Path, *, check: bool = True) -> Path:
    if check:
        problems = validate_config(config)
        if problems:
            raise ConfigError("; ".join(problems))
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(to_yaml(config), encoding="utf-8")
    return path
