# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""Rüzgâr komut satırı arayüzü."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

from . import __version__, config_gen
from .config_gen import ConfigError, TunnelOptions
from .diagnostics import check_split, connectivity_test, read_config
from .installer import InstallError, check_mihomo_config, install, mihomo_version
from .paths import (
    account_path,
    config_dir,
    ensure_dir,
    find_mihomo,
    is_root,
    log_path,
    mihomo_config_path,
    require_root,
)
from .runner import RunError, logs, restart, start, status, stop
from .warp import WarpAccount, WarpClient, WarpError

class AccountMissing(RuntimeError):
    """WARP hesabı henüz oluşturulmamış."""


TEMPLATE_DIR = Path(__file__).parent.parent / "packaging" / "systemd"
SERVICE_PATH = Path("/etc/systemd/system/ruzgar.service")


# ---------------------------------------------------------------------------
# yardımcılar
# ---------------------------------------------------------------------------

def _base(args) -> Path:
    return config_dir(args.config_dir)


def _load_account(base: Path) -> WarpAccount:
    path = account_path(base)
    if not path.is_file():
        raise AccountMissing(
            "WARP hesabı bulunamadı.\n"
            "Önce şunu çalıştırın: ruzgar register\n"
            "(veya wgcf profili içe aktarın: ruzgar import-wgcf <profil>)"
        )
    return WarpAccount.from_dict(json.loads(path.read_text(encoding="utf-8")))


def _save_account(base: Path, account: WarpAccount) -> Path:
    ensure_dir(base)
    path = account_path(base)
    path.write_text(json.dumps(account.to_dict(), indent=2), encoding="utf-8")
    path.chmod(0o600)
    return path


def _options_from_args(args) -> TunnelOptions:
    services = tuple(s.strip() for s in (args.services or "discord,roblox").split(",") if s.strip())
    return TunnelOptions(
        services=services,
        extra_domains=list(args.domain or []),
        extra_cidrs=list(args.cidr or []),
        direct_dns=list(args.direct_dns or []),
        device=args.device,
        mtu=args.mtu,
        mixed_port=args.mixed_port,
        warp_probe_port=getattr(args, "warp_probe_port", 7891),
        warp_port=getattr(args, "warp_port", None),
        include_uids=list(args.include_uid or []),
        log_level=args.log_level,
    )


def _rebuild_config(base: Path, opts: TunnelOptions, verify: bool = True) -> Path:
    account = _load_account(base)
    config = config_gen.build_config(account, opts)
    path = config_gen.write_config(config, mihomo_config_path(base))
    if verify:
        binary = find_mihomo()
        if binary:
            ok, output = check_mihomo_config(binary, path)
            if not ok:
                raise ConfigError(f"mihomo yapılandırmayı reddetti:\n{output}")
    return path


# ---------------------------------------------------------------------------
# komutlar
# ---------------------------------------------------------------------------

def cmd_register(args) -> int:
    base = _base(args)
    ensure_dir(base)
    existing = account_path(base)
    if existing.is_file() and not args.force:
        print(f"Zaten kayıtlı bir WARP hesabı var: {existing}")
        print("Yeni hesap için: ruzgar register --force")
        return 1

    client = WarpClient(timeout=args.timeout, api_base=args.api_base)
    print("Cloudflare WARP'a ücretsiz cihaz kaydı yapılıyor…")
    try:
        account = client.register(model=args.model)
    except WarpError as exc:
        print(f"\n✗ Kayıt başarısız: {exc}", file=sys.stderr)
        print(
            "\nAlternatif: wgcf ile hesap açıp içe aktarın:\n"
            "  wgcf register --accept-tos && wgcf generate\n"
            "  ruzgar import-wgcf wgcf-profile.conf",
            file=sys.stderr,
        )
        return 2

    path = _save_account(base, account)
    print("✓ WARP hesabı oluşturuldu")
    print(f"  cihaz kimliği : {account.device_id}")
    print(f"  tünel adresi  : {account.address_v4}"
          + (f", {account.address_v6}" if account.address_v6 else ""))
    print(f"  sunucu        : {account.peer.endpoint}:{account.peer.port}")
    print(f"  kayıt dosyası : {path} (chmod 600)")
    print("\nSıradaki adım: ruzgar setup")
    return 0


def cmd_setup(args) -> int:
    base = _base(args)
    opts = _options_from_args(args)
    try:
        path = _rebuild_config(base, opts, verify=not args.skip_verify)
    except ConfigError as exc:
        print(f"✗ Yapılandırma hatası: {exc}", file=sys.stderr)
        return 2

    account = _load_account(base)
    suffixes, keywords = config_gen.collect_domains(opts)
    cidrs = config_gen.collect_cidrs(opts)

    print("✓ Yapılandırma üretildi:", path)
    print(f"  servisler        : {', '.join(opts.services) or '(yok)'}")
    print(f"  alan adı kuralı  : {len(suffixes)} son ek + {len(keywords)} anahtar kelime")
    print(f"  CIDR             : {len(cidrs)} blok")
    print(f"  WARP sunucusu    : {account.peer.endpoint}:{account.peer.port}")
    print(f"  TUN aygıtı       : {opts.device} (MTU {opts.mtu})")
    print(f"  proxy portu      : {opts.mixed_port}")
    print("\n  Tüm diğer trafik DOĞRUDAN gider (tam hız).")
    if args.verify_kernel and find_mihomo():
        ok, out = check_mihomo_config(find_mihomo(), path)
        print("  mihomo -t:", "✓ geçerli" if ok else f"✗ {out}")
    return 0


def cmd_import_wgcf(args) -> int:
    """wgcf-profile.conf dosyasını içe aktarır (WARP API engellendiğinde)."""
    base = _base(args)
    source = Path(args.profile).expanduser()
    if not source.is_file():
        print(f"✗ Dosya bulunamadı: {source}", file=sys.stderr)
        return 2

    private_key = public_key = address_v4 = address_v6 = ""
    peer_public = ""
    endpoint, port = "", 2408

    for raw in source.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("["):
            continue
        if "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        key_lower = key.lower()
        if key_lower == "privatekey":
            private_key = value
        elif key_lower == "publickey":
            peer_public = value
        elif key_lower == "address":
            for chunk in value.split(","):
                chunk = chunk.strip()
                if ":" in chunk and not address_v6:
                    address_v6 = chunk
                elif chunk and not address_v4:
                    address_v4 = chunk
        elif key_lower == "endpoint":
            host, _, port_str = value.rpartition(":")
            endpoint = host or value
            port = int(port_str) if port_str.isdigit() else 2408

    if not private_key or not peer_public or not address_v4:
        print("✗ Profil eksik görünüyor (PrivateKey/PublicKey/Address bulunamadı).", file=sys.stderr)
        return 2

    from .wgcrypto import is_valid_key, public_from_private

    if not is_valid_key(private_key):
        print(
            "✗ Profildeki PrivateKey geçersiz (44 karakterlik base64 olmalı).\n"
            "  Profili yeniden üret: wgcf generate",
            file=sys.stderr,
        )
        return 2

    account = WarpAccount(
        private_key=private_key,
        public_key=public_from_private(private_key),
        address_v4=address_v4 if "/" in address_v4 else f"{address_v4}/32",
        address_v6=address_v6,
        peer=__import__("ruzgar.warp", fromlist=["WarpPeer"]).WarpPeer(
            public_key=peer_public, endpoint=endpoint or "engage.cloudflareclient.com", port=port
        ),
        device_id="imported",
        access_token="",
        license_key="",
    )
    path = _save_account(base, account)
    print("✓ wgcf profili içe aktarıldı:", path)
    print("Sıradaki adım: ruzgar setup")
    return 0


def cmd_install_mihomo(args) -> int:
    dest = Path(args.dest).expanduser() if args.dest else None
    try:
        binary = install(
            source=args.path,
            version=args.version,
            dest=dest,
            allow_npm=not args.no_npm,
            log=lambda msg: print(f"  {msg}"),
        )
    except InstallError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 2
    print(f"✓ mihomo kuruldu: {binary}")
    print(f"  {mihomo_version(binary)}")
    return 0


def cmd_start(args) -> int:
    base = _base(args)
    try:
        result = start(base, foreground=args.foreground)
    except RunError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    if args.foreground:
        return 0
    print(f"✓ Tünel çalışıyor (pid {result.pid})")
    print(f"  günlük: {log_path(base)}")
    print("  Durdurmak için: sudo ruzgar stop")
    return 0


def cmd_stop(args) -> int:
    stop(_base(args))
    print("✓ Tünel durduruldu")
    return 0


def cmd_restart(args) -> int:
    try:
        result = restart(_base(args))
    except RunError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 1
    print(f"✓ Yeniden başlatıldı (pid {result.pid})")
    return 0


def cmd_status(args) -> int:
    base = _base(args)
    st = status(base)
    print("Rüzgâr durumu")
    print("─────────────")
    if st.running:
        print(f"  tünel      : ✓ çalışıyor (pid {st.pid})")
    else:
        print("  tünel      : ✗ kapalı")
    print(f"  çekirdek   : {st.core or '(bulunamadı)'}")
    print(f"  yapılandırma: {st.config or '(yok)'}")

    cfg_path = mihomo_config_path(base)
    if cfg_path.is_file():
        cfg = read_config(cfg_path)
        tun = cfg.get("tun") or {}
        route4 = tun.get("inet4-route-address") or []
        rules = cfg.get("rules") or []
        print(f"  TUN        : {tun.get('device', '?')} — {len(route4)} CIDR rotada")
        print(f"  kural      : {len(rules)} satır (son: {rules[-1] if rules else '—'})")

    if args.check:
        print()
        report = check_split(base=base)
        print(report.render())
        print()
        print("SONUÇ:", "✓ bölünmüş tünel doğru çalışıyor" if report.ok else "✗ sorun var")
        return 0 if report.ok else 1
    return 0


def cmd_test(args) -> int:
    from .diagnostics import speed_compare

    print("Hız karşılaştırması")
    print("───────────────────")
    print(speed_compare())
    print()
    report = connectivity_test()
    print(report.render())
    print()
    print("SONUÇ:", "✓ bağlantılar çalışıyor" if report.ok else "✗ bazı testler başarısız")
    return 0 if report.ok else 1


def cmd_logs(args) -> int:
    print(logs(_base(args), lines=args.lines))
    return 0


def cmd_services(args) -> int:
    for service in config_gen.KNOWN_SERVICES:
        suffixes, keywords = config_gen.load_service_domains(service)
        cidrs = config_gen.load_service_cidrs(service)
        print(f"{service}: {len(suffixes)} alan adı, {len(keywords)} anahtar kelime, {len(cidrs)} CIDR")
    return 0


def cmd_refresh(args) -> int:
    base = _base(args)
    account = _load_account(base)
    if not account.device_id or account.device_id == "imported":
        print("✗ İçe aktarılmış hesaplar yenilenemez (device_id yok).", file=sys.stderr)
        return 1
    try:
        WarpClient(timeout=args.timeout).refresh(account)
    except WarpError as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 2
    _save_account(base, account)
    print(f"✓ WARP bilgileri güncellendi: {account.peer.endpoint}:{account.peer.port}")
    print("  Yapılandırmayı yeniden üretmek için: ruzgar setup")
    return 0


def cmd_install_service(args) -> int:
    require_root("systemd servisi kurulumu")
    binary = find_mihomo()
    if binary is None:
        print("✗ mihomo bulunamadı; önce `sudo ruzgar install-mihomo`.", file=sys.stderr)
        return 2
    base = _base(args).resolve()
    if not (base / "config.yaml").is_file():
        print(f"✗ {base}/config.yaml yok; önce `ruzgar setup`.", file=sys.stderr)
        return 2

    template = TEMPLATE_DIR / "ruzgar.service"
    if not template.is_file():
        print(f"✗ Servis şablonu bulunamadı: {template}", file=sys.stderr)
        return 2
    content = template.read_text(encoding="utf-8")
    content = (
        content.replace("@RUZGAR_BIN@", str(binary))
        .replace("@RUZGAR_HOME@", str(base))
    )
    SERVICE_PATH.write_text(content, encoding="utf-8")
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    print(f"✓ Servis kuruldu: {SERVICE_PATH}")
    print("  Etkinleştir: sudo systemctl enable --now ruzgar")
    return 0


def cmd_uninstall_service(args) -> int:
    require_root("servis kaldırma")
    subprocess.run(["systemctl", "disable", "--now", "ruzgar"], check=False)
    SERVICE_PATH.unlink(missing_ok=True)
    subprocess.run(["systemctl", "daemon-reload"], check=False)
    print("✓ Servis kaldırıldı")
    return 0


def cmd_up(args) -> int:
    """Kayıttan başlatmaya kadar her şeyi yapar."""
    base = _base(args)
    if not find_mihomo():
        print("→ mihomo kuruluyor…")
        if cmd_install_mihomo(argparse.Namespace(path=None, version=None, dest=None, no_npm=False)):
            return 2
    if not account_path(base).is_file():
        print("→ WARP hesabı oluşturuluyor…")
        if cmd_register(argparse.Namespace(
            config_dir=args.config_dir, force=False, timeout=20.0,
            api_base="https://api.cloudflareclient.com", model=None,
        )):
            return 2
    print("→ Yapılandırma üretiliyor…")
    if cmd_setup(argparse.Namespace(
        config_dir=args.config_dir,
        services="discord,roblox",
        domain=None, cidr=None, direct_dns=None,
        device="ruzgar0", mtu=1280, mixed_port=7890,
        include_uid=None, log_level="warning",
        skip_verify=False, verify_kernel=True,
    )):
        return 2
    print("→ Tünel başlatılıyor…")
    if cmd_start(argparse.Namespace(config_dir=args.config_dir, foreground=False)):
        return 1
    print()
    return cmd_status(argparse.Namespace(config_dir=args.config_dir, check=True))


# ---------------------------------------------------------------------------
# ayrıştırıcı
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ruzgar",
        description="Rüzgâr — sadece Discord/Roblox trafiğini tüneller, geri kalanı tam hızda bırakır.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Örnekler:\n"
            "  sudo ruzgar up                  # kur, kaydol, başlat\n"
            "  ruzgar setup --services discord # sadece Discord\n"
            "  sudo ruzgar status --check      # split-tunnel doğrulaması\n"
        ),
    )
    parser.add_argument("--version", action="version", version=f"ruzgar {__version__}")
    parser.add_argument(
        "--config-dir", default=None,
        help="yapılandırma dizini (varsayılan: ~/.config/ruzgar)",
    )

    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("register", help="Cloudflare WARP hesabı oluştur")
    p.add_argument("--force", action="store_true", help="var olan hesabın üzerine yaz")
    p.add_argument("--timeout", type=float, default=20.0)
    p.add_argument("--api-base", default="https://api.cloudflareclient.com")
    p.add_argument("--model", default=None, help="WARP panelinde görünecek cihaz modeli")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("setup", help="mihomo yapılandırması üret")
    p.add_argument("--services", default="discord,roblox", help="virgülle ayrılmış servisler")
    p.add_argument("--domain", action="append", help="ek alan adı (tekrarlanabilir)")
    p.add_argument("--cidr", action="append", help="ek IP bloğu (tekrarlanabilir)")
    p.add_argument("--direct-dns", action="append", help="tünel dışı için DNS sunucuları")
    p.add_argument("--device", default="ruzgar0", help="TUN aygıt adı")
    p.add_argument("--mtu", type=int, default=1280)
    p.add_argument("--mixed-port", type=int, default=7890)
    p.add_argument("--warp-probe-port", type=int, default=7891,
                   help="kuralları atlayan zorla-WARP kanalı (doğrulama için)")
    p.add_argument("--warp-port", type=int, default=None,
                   help="WARP endpoint portu (bazı ağlar 2408'i engeller: 500/1701 dene)")
    p.add_argument("--include-uid", type=int, action="append", help="sadece bu uid'ler tünellensin")
    p.add_argument("--log-level", default="warning", choices=["silent", "error", "warning", "info", "debug"])
    p.add_argument("--skip-verify", action="store_true", help="dahili kontrolleri atla")
    p.add_argument("--verify-kernel", action="store_true", help="mihomo -t ile de doğrula")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("import-wgcf", help="wgcf profili içe aktar")
    p.add_argument("profile", help="wgcf-profile.conf yolu")
    p.set_defaults(func=cmd_import_wgcf)

    p = sub.add_parser("install-mihomo", help="mihomo çekirdeğini indir/kur")
    p.add_argument("--path", help="yerel mihomo dosyası (.gz olabilir)")
    p.add_argument("--version", help="sürüm etiketi (varsayılan: en son)")
    p.add_argument("--dest", help="kurulum yolu (varsayılan: /usr/local/bin/mihomo)")
    p.add_argument("--no-npm", action="store_true", help="npm yedeğini kullanma")
    p.set_defaults(func=cmd_install_mihomo)

    p = sub.add_parser("start", help="tüneli başlat")
    p.add_argument("-f", "--foreground", action="store_true", help="ön planda çalıştır")
    p.set_defaults(func=cmd_start)

    sub.add_parser("stop", help="tüneli durdur").set_defaults(func=cmd_stop)
    sub.add_parser("restart", help="tüneli yeniden başlat").set_defaults(func=cmd_restart)

    p = sub.add_parser("status", help="durum göster")
    p.add_argument("--check", action="store_true", help="split-tunnel doğrulaması yap")
    p.set_defaults(func=cmd_status)

    sub.add_parser("test", help="bağlantı testleri").set_defaults(func=cmd_test)

    p = sub.add_parser("logs", help="çekirdek günlüğü")
    p.add_argument("-n", "--lines", type=int, default=40)
    p.set_defaults(func=cmd_logs)

    sub.add_parser("services", help="bilinen servisleri listele").set_defaults(func=cmd_services)

    p = sub.add_parser("refresh", help="WARP endpoint bilgilerini tazele")
    p.add_argument("--timeout", type=float, default=20.0)
    p.set_defaults(func=cmd_refresh)

    sub.add_parser("install-service", help="systemd servisi kur").set_defaults(func=cmd_install_service)
    sub.add_parser("uninstall-service", help="systemd servisini kaldır").set_defaults(func=cmd_uninstall_service)

    sub.add_parser("up", help="kur + kaydol + başlat").set_defaults(func=cmd_up)
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("\nİptal edildi.", file=sys.stderr)
        return 130
    except (ConfigError, RunError, InstallError, AccountMissing) as exc:
        print(f"✗ {exc}", file=sys.stderr)
        return 2


def entry() -> None:  # pragma: no cover
    raise SystemExit(main())


def _unused(*_args) -> None:  # pragma: no cover
    return None


_ = (os, shutil, is_root)


if __name__ == "__main__":  # pragma: no cover
    entry()
