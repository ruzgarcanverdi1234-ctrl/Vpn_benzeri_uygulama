# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""Split-tunnel yapılandırmasının en kritik testleri.

Bu testler ürünün temel vaadini korur: **tüm trafik tünele girmez**.
"""

from __future__ import annotations

import ipaddress

import pytest

from ruzgar import config_gen
from ruzgar.config_gen import (
    ConfigError,
    TunnelOptions,
    build_config,
    build_rules,
    collect_cidrs,
    collect_domains,
    to_yaml,
    validate_config,
)
from ruzgar.warp import WarpAccount, WarpPeer
from ruzgar.wgcrypto import generate_keypair


@pytest.fixture()
def account() -> WarpAccount:
    keys = generate_keypair()
    return WarpAccount(
        private_key=keys.private_key,
        public_key=keys.public_key,
        address_v4="172.16.0.2/32",
        address_v6="2606:4700:110:8a1e::1/128",
        peer=WarpPeer(
            public_key="bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo=",
            endpoint="engage.cloudflareclient.com",
            port=2408,
        ),
        device_id="test-device",
        access_token="token",
    )


def test_default_config_is_valid(account):
    config = build_config(account, TunnelOptions())
    assert validate_config(config) == []


def test_route_never_contains_default_route(account):
    """En önemli test: TUN'a asla 0.0.0.0/0 verilmez."""
    config = build_config(account, TunnelOptions())
    route = config["tun"]["inet4-route-address"]
    assert "0.0.0.0/0" not in route
    for cidr in route:
        net = ipaddress.ip_network(cidr)
        assert net.prefixlen >= 8, f"{cidr} çok geniş — hız kaybı riski"


def test_route_covers_fakeip_range(account):
    """fake-ip'ler rotada olmazsa tünel hiç çalışmaz."""
    config = build_config(account, TunnelOptions())
    route = [ipaddress.ip_network(c) for c in config["tun"]["inet4-route-address"]]
    fake = ipaddress.ip_network(config["dns"]["fake-ip-range"], strict=False)
    assert any(fake.subnet_of(net) or fake == net for net in route), (
        "fake-ip aralığı rotada yok — Discord/Roblox trafiği tünele girmez"
    )


def test_only_whitelisted_domains_get_fakeip(account):
    """Diğer alan adları gerçek IP almalı, yoksa tüm trafik tünelden geçer."""
    dns = build_config(account, TunnelOptions())["dns"]
    assert dns["enhanced-mode"] == "fake-ip"
    assert dns["fake-ip-filter-mode"] == "whitelist"
    filters = dns["fake-ip-filter"]
    assert "+.discord.com" in filters
    assert "+.roblox.com" in filters
    # whitelist modunda "tüm alan adları" jokeri olmamalı
    assert "*" not in filters


def test_fakeip_filter_has_no_invalid_wildcards(account):
    """mihomo etiket ortasında joker kabul etmez (*discord* geçersiz)."""
    filters = build_config(account, TunnelOptions())["dns"]["fake-ip-filter"]
    for entry in filters:
        assert not (entry.startswith("*") and entry.endswith("*") and len(entry) > 2)


def test_rules_end_with_direct_match(account):
    rules = build_config(account, TunnelOptions())["rules"]
    assert rules[-1] == "MATCH,DIRECT"


def test_discord_and_roblox_route_to_warp(account):
    rules = build_config(account, TunnelOptions())["rules"]
    assert "DOMAIN-SUFFIX,discord.com,warp" in rules
    assert "DOMAIN-SUFFIX,roblox.com,warp" in rules
    assert any(rule.startswith("DOMAIN-KEYWORD,roblox,warp") for rule in rules)


def test_private_networks_are_direct(account):
    rules = build_config(account, TunnelOptions())["rules"]
    assert "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve" in rules
    assert "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve" in rules


def test_service_selection_filters_rules(account):
    only_discord = build_config(account, TunnelOptions(services=("discord",)))
    joined = "\n".join(only_discord["rules"])
    assert "DOMAIN-SUFFIX,discord.com" in joined
    assert "DOMAIN-SUFFIX,roblox.com" not in joined


def test_unknown_service_rejected(account):
    with pytest.raises(ConfigError, match="bilinmeyen servis"):
        build_config(account, TunnelOptions(services=("tiktok",)))


def test_empty_selection_rejected(account):
    with pytest.raises(ConfigError):
        build_config(account, TunnelOptions(services=()))


def test_extra_domain_and_cidr(account):
    opts = TunnelOptions(extra_domains=["ornek.com"], extra_cidrs=["203.0.113.0/24"])
    config = build_config(account, opts)
    assert "DOMAIN-SUFFIX,ornek.com,warp" in config["rules"]
    assert "IP-CIDR,203.0.113.0/24,warp,no-resolve" in config["rules"]
    assert "+.ornek.com" in config["dns"]["fake-ip-filter"]
    assert "203.0.113.0/24" in config["tun"]["inet4-route-address"]


def test_invalid_extra_cidr_rejected(account):
    with pytest.raises(ConfigError, match="geçersiz CIDR"):
        build_config(account, TunnelOptions(extra_cidrs=["999.1.1.1/24"]))


def test_invalid_domain_rejected(account):
    with pytest.raises(ConfigError, match="geçersiz alan adı"):
        build_config(account, TunnelOptions(extra_domains=["kötü/alan"]))


def test_invalid_mtu_rejected(account):
    with pytest.raises(ConfigError, match="MTU"):
        build_config(account, TunnelOptions(mtu=9000))


def test_warp_proxy_uses_warp_dns(account):
    proxy = build_config(account, TunnelOptions())["proxies"][0]
    assert proxy["type"] == "wireguard"
    assert proxy["private-key"] == account.private_key
    assert proxy["public-key"] == account.peer.public_key
    assert proxy["server"] == account.peer.endpoint
    assert proxy["port"] == 2408
    assert proxy["ip"] == "172.16.0.2/32"
    assert proxy["mtu"] == 1280
    assert proxy["remote-dns-resolve"] is True


def test_ipv6_disabled_without_v6_address():
    keys = generate_keypair()
    account = WarpAccount(
        private_key=keys.private_key,
        public_key=keys.public_key,
        address_v4="172.16.0.2/32",
        address_v6="",
        peer=WarpPeer(public_key="k", endpoint="e", port=2408),
        device_id="d",
        access_token="t",
    )
    config = build_config(account, TunnelOptions())
    assert "ipv6" not in config["proxies"][0]
    assert config["dns"]["ipv6"] is False


def test_include_uid_is_passed_to_tun(account):
    config = build_config(account, TunnelOptions(include_uids=[1000]))
    assert config["tun"]["include-uid"] == [1000]


def test_validate_catches_default_route():
    broken = {
        "proxies": [{"name": "warp"}],
        "tun": {"enable": True, "inet4-route-address": ["0.0.0.0/0"]},
        "dns": {"enhanced-mode": "fake-ip", "fake-ip-filter-mode": "whitelist"},
        "rules": ["MATCH,DIRECT"],
    }
    problems = validate_config(broken)
    assert any("varsayılan yol" in p for p in problems)


def test_validate_catches_blacklist_mode():
    broken = {
        "proxies": [{"name": "warp"}],
        "tun": {"enable": True, "inet4-route-address": ["198.18.0.0/16"]},
        "dns": {"enhanced-mode": "fake-ip", "fake-ip-filter-mode": "blacklist"},
        "rules": ["MATCH,DIRECT"],
    }
    problems = validate_config(broken)
    assert any("whitelist" in p for p in problems)


def test_validate_catches_missing_match():
    broken = {
        "proxies": [{"name": "warp"}],
        "tun": {"enable": True, "inet4-route-address": ["198.18.0.0/16"]},
        "dns": {"enhanced-mode": "fake-ip", "fake-ip-filter-mode": "whitelist"},
        "rules": ["DOMAIN-SUFFIX,a.com,warp"],
    }
    assert any("MATCH" in p for p in validate_config(broken))


def test_yaml_roundtrip(account):
    yaml = pytest.importorskip("yaml")
    config = build_config(account, TunnelOptions())
    parsed = yaml.safe_load(to_yaml(config))
    assert parsed["tun"] == config["tun"]
    assert parsed["rules"] == config["rules"]
    assert parsed["dns"]["fake-ip-filter"] == config["dns"]["fake-ip-filter"]


def test_yaml_quotes_off_and_special_values(account):
    config = build_config(account, TunnelOptions())
    text = to_yaml(config)
    # "off" YAML 1.1'de boolean; tırnaklanmazsa mihomo yanlış okur
    assert "find-process-mode: 'off'" in text or 'find-process-mode: "off"' in text


def test_collect_domains_deduplicates():
    suffixes, keywords = collect_domains(TunnelOptions())
    assert len(suffixes) == len(set(suffixes))
    assert "discord.com" in suffixes
    assert "roblox.com" in suffixes
    assert "roblox" in keywords


def test_collect_cidrs_normalises():
    cidrs = collect_cidrs(TunnelOptions())
    assert len(cidrs) == len(set(cidrs))
    for cidr in cidrs:
        ipaddress.ip_network(cidr)  # geçerli olmalı


def test_rule_provider_mode(account):
    config = build_config(account, TunnelOptions(rule_sets=True))
    assert "rule-providers" in config
    assert "discord" in config["rule-providers"]
    assert config["rules"][0].startswith("RULE-SET,discord")


def test_build_rules_without_account_placeholder():
    rules = build_rules(TunnelOptions(services=("roblox",)))
    assert rules[-1] == "MATCH,DIRECT"
    assert any("roblox" in rule for rule in rules)


def test_config_gen_exposes_known_services():
    assert config_gen.KNOWN_SERVICES == ("discord", "roblox")


# --- sistem DNS tespiti ---------------------------------------------------

def test_detect_system_dns_reads_resolv_conf(tmp_path):
    conf = tmp_path / "resolv.conf"
    conf.write_text("# yorum\nnameserver 192.168.1.1\nnameserver 9.9.9.9\n")
    assert config_gen.detect_system_dns(str(conf)) == ["192.168.1.1", "9.9.9.9"]


def test_detect_system_dns_skips_systemd_stub(tmp_path):
    conf = tmp_path / "resolv.conf"
    conf.write_text("nameserver 127.0.0.53\nnameserver 192.168.1.1\n")
    assert config_gen.detect_system_dns(str(conf)) == ["192.168.1.1"]


def test_detect_system_dns_falls_back_when_only_stub(tmp_path):
    conf = tmp_path / "resolv.conf"
    conf.write_text("nameserver 127.0.0.53\n")
    assert config_gen.detect_system_dns(str(conf)) == config_gen.FALLBACK_DIRECT_DNS


def test_detect_system_dns_falls_back_when_missing(tmp_path):
    assert config_gen.detect_system_dns(str(tmp_path / "yok")) == config_gen.FALLBACK_DIRECT_DNS


def test_dns_never_uses_system_scheme(account):
    """system:// bazı ortamlarda çalışmıyor; açık adres yazılmalı."""
    dns = build_config(account, TunnelOptions())["dns"]
    for key in ("nameserver", "default-nameserver", "proxy-server-nameserver", "direct-nameserver"):
        assert "system://" not in dns[key], key
        assert dns[key], key


def test_dns_does_not_respect_rules(account):
    """respect-rules açık olsa DNS sorguları tünele sapardı."""
    dns = build_config(account, TunnelOptions())["dns"]
    assert dns["respect-rules"] is False
    assert "fallback" not in dns


def test_nameserver_is_system_dns(account):
    dns = build_config(account, TunnelOptions())["dns"]
    assert dns["nameserver"] == config_gen.detect_system_dns()


def test_explicit_direct_dns_wins(account):
    dns = build_config(account, TunnelOptions(direct_dns=["9.9.9.9"]))["dns"]
    assert dns["nameserver"] == ["9.9.9.9"]
    assert dns["direct-nameserver"] == ["9.9.9.9"]


# --- zorla-WARP kanalı (doğrulamanın doğru çalışması için şart) -----------

def test_warp_probe_listener_exists(account):
    """Kurallara tabi olmayan bir kanal olmadan tünel IP'si ölçülemez."""
    cfg = build_config(account, TunnelOptions())
    probes = [l for l in cfg["listeners"] if l.get("proxy") == config_gen.WARP_PROXY_NAME]
    assert len(probes) == 1
    probe = probes[0]
    assert probe["type"] == "socks"
    assert probe["listen"] == "127.0.0.1"
    assert probe["udp"] is True
    assert probe["port"] == TunnelOptions().warp_probe_port


def test_warp_probe_binds_loopback_only(account):
    """Kanal dışarıya açılmamalı — aksi halde açık proxy olur."""
    cfg = build_config(account, TunnelOptions())
    for listener in cfg["listeners"]:
        assert listener["listen"] in {"127.0.0.1", "::1"}, listener


def test_warp_probe_port_differs_from_mixed_port(account):
    opts = TunnelOptions(mixed_port=7891, warp_probe_port=7891)
    with pytest.raises(ConfigError, match="aynı olamaz"):
        build_config(account, opts)


def test_invalid_probe_port_rejected(account):
    with pytest.raises(ConfigError, match="warp_probe_port"):
        build_config(account, TunnelOptions(warp_probe_port=70000))


def test_validate_catches_missing_probe_listener(account):
    cfg = build_config(account, TunnelOptions())
    cfg["listeners"] = []
    assert any("zorla-WARP" in p for p in validate_config(cfg))


def test_validate_catches_probe_with_unknown_proxy(account):
    cfg = build_config(account, TunnelOptions())
    cfg["listeners"][0]["proxy"] = "olmayan-proxy"
    assert any("tanımsız proxy" in p for p in validate_config(cfg))


def test_warp_port_override(account):
    """Bazı ağlar 2408 UDP'yi engeller; port değiştirilebilmeli."""
    cfg = build_config(account, TunnelOptions(warp_port=500))
    assert cfg["proxies"][0]["port"] == 500


def test_warp_port_default_uses_account(account):
    cfg = build_config(account, TunnelOptions())
    assert cfg["proxies"][0]["port"] == account.peer.port
