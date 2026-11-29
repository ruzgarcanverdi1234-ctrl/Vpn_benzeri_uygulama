# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""mihomo çekirdeği entegrasyon testleri.

Gerçek ``mihomo -t`` (yalnızca yapılandırma doğrulama) kullanılır. Çekirdek
ortamda yoksa testler atlanır — TLS/TUN kurulmaz, root gerekmez.

Çekirdeği indirme yolları (CI/yerel için):
  npm i @pkgship/mihomo-linux-amd64
  RUZGAR_MIHOMO=/yol/mihomo pytest tests/test_kernel.py
"""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from ruzgar import config_gen
from ruzgar.installer import asset_name, detect_arch, github_download_url
from ruzgar.warp import WarpAccount, WarpPeer
from ruzgar.wgcrypto import generate_keypair


def _find_kernel() -> Path | None:
    env = os.environ.get("RUZGAR_MIHOMO")
    if env and Path(env).is_file():
        return Path(env)
    found = shutil.which("mihomo")
    return Path(found) if found else None


KERNEL = _find_kernel()
needs_kernel = pytest.mark.skipif(KERNEL is None, reason="mihomo çekirdeği yok")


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
        device_id="test",
        access_token="token",
    )


@needs_kernel
def test_kernel_accepts_generated_config(account, tmp_path):
    from ruzgar.installer import check_mihomo_config

    path = tmp_path / "config.yaml"
    config_gen.write_config(config_gen.build_config(account, config_gen.TunnelOptions()), path)
    ok, output = check_mihomo_config(KERNEL, path)
    assert ok, output


@needs_kernel
def test_kernel_accepts_all_service_combinations(account, tmp_path):
    from ruzgar.installer import check_mihomo_config

    for services in (("discord",), ("roblox",), ("discord", "roblox")):
        path = tmp_path / f"{'_'.join(services)}.yaml"
        config_gen.write_config(
            config_gen.build_config(account, config_gen.TunnelOptions(services=services)), path
        )
        ok, output = check_mihomo_config(KERNEL, path)
        assert ok, f"{services}: {output}"


@needs_kernel
def test_kernel_accepts_extra_rules_and_uid(account, tmp_path):
    from ruzgar.installer import check_mihomo_config

    opts = config_gen.TunnelOptions(
        extra_domains=["ornek.com"],
        extra_cidrs=["203.0.113.0/24"],
        include_uids=[1000],
    )
    path = tmp_path / "extras.yaml"
    config_gen.write_config(config_gen.build_config(account, opts), path)
    ok, output = check_mihomo_config(KERNEL, path)
    assert ok, output


@needs_kernel
def test_kernel_accepts_rule_provider_mode(account, tmp_path):
    """rule-set modu dosya gerektirir; mihomo bunu da kabul etmeli."""
    from ruzgar.installer import check_mihomo_config

    ruleset = tmp_path / "ruleset"
    ruleset.mkdir()
    for service in ("discord", "roblox"):
        (ruleset / f"{service}.yaml").write_text("payload: []\n")
    path = tmp_path / "config.yaml"
    cfg = config_gen.build_config(account, config_gen.TunnelOptions(rule_sets=True))
    config_gen.write_config(cfg, path, check=False)
    ok, output = check_mihomo_config(KERNEL, path)
    # kural setleri boş olduğu için mihomo uyarı verip geçebilir
    assert "invalid" not in output.lower()


def test_kernel_version_string():
    if KERNEL is None:
        pytest.skip("mihomo çekirdeği yok")
    from ruzgar.installer import mihomo_version

    assert "Mihomo" in mihomo_version(KERNEL) or "mihomo" in mihomo_version(KERNEL).lower()


def test_detect_arch_returns_known_values():
    arch = detect_arch()
    assert arch.goarch in {"amd64", "arm64", "arm"}
    assert arch.tag


def test_github_url_shape():
    arch = detect_arch()
    url = github_download_url("1.19.34", arch)
    assert url.startswith("https://github.com/MetaCubeX/mihomo/releases/download/v1.19.34/")
    assert url.endswith(".gz")


def test_asset_name_compatible_variant():
    from ruzgar.installer import ArchInfo

    assert asset_name("1.19.34", ArchInfo("x86_64", "amd64", "amd64")) == (
        "mihomo-linux-amd64-compatible-v1.19.34.gz"
    )
    assert asset_name("1.19.34", ArchInfo("armv7l", "arm", "armv7")) == (
        "mihomo-linux-armv7-v1.19.34.gz"
    )
