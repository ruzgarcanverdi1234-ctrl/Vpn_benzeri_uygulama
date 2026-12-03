# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""mihomo çekirdeğini indirme / kurma yardımcıları.

Kurulum sırası:
1. ``--path`` ile verilen yerel dosya
2. GitHub Releases (resmî kaynak)
3. npm ``@pkgship/mihomo`` (GitHub engelliyse yedek)
4. PyPI ``mihomo`` paketi (son çare)
"""

from __future__ import annotations

import gzip
import json
import os
import platform
import shutil
import stat
import subprocess
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .paths import have_command, run

GITHUB_API = "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
PINNED_VERSION = "1.19.34"
INSTALL_DIR = Path("/usr/local/bin")
NPM_PACKAGES = {
    ("amd64", "linux"): "@pkgship/mihomo-linux-amd64",
    ("arm64", "linux"): "@pkgship/mihomo-linux-arm64",
}


class InstallError(RuntimeError):
    pass


@dataclass
class ArchInfo:
    machine: str
    goarch: str
    tag: str  # mihomo asset adındaki mimari etiketi


def detect_arch() -> ArchInfo:
    machine = platform.machine().lower()
    mapping = {
        "x86_64": ("amd64", "amd64"),
        "amd64": ("amd64", "amd64"),
        "aarch64": ("arm64", "arm64"),
        "arm64": ("arm64", "arm64"),
        "armv7l": ("arm", "armv7"),
        "armv6l": ("arm", "armv6"),
    }
    if machine not in mapping:
        raise InstallError(f"desteklenmeyen mimari: {machine}")
    goarch, tag = mapping[machine]
    return ArchInfo(machine=machine, goarch=goarch, tag=tag)


def asset_name(version: str, arch: ArchInfo) -> str:
    # resmî adlandırma: mihomo-linux-<arch>-compatible-vX.Y.Z.gz
    variant = "-compatible" if arch.tag in {"amd64", "arm64"} else ""
    return f"mihomo-linux-{arch.tag}{variant}-v{version}.gz"


def github_download_url(version: str, arch: ArchInfo) -> str:
    return (
        "https://github.com/MetaCubeX/mihomo/releases/download/"
        f"v{version}/{asset_name(version, arch)}"
    )


def latest_version(timeout: float = 15.0) -> str:
    try:
        with urllib.request.urlopen(GITHUB_API, timeout=timeout) as resp:
            data = json.load(resp)
        tag = data.get("tag_name", "").lstrip("v")
        return tag or PINNED_VERSION
    except Exception:
        return PINNED_VERSION


def _download(url: str, dest: Path, timeout: float = 120.0) -> Path:
    with urllib.request.urlopen(url, timeout=timeout) as resp, dest.open("wb") as handle:
        shutil.copyfileobj(resp, handle)
    return dest


def _extract_gz(src: Path, dest: Path) -> Path:
    with gzip.open(src, "rb") as reader, dest.open("wb") as writer:
        shutil.copyfileobj(reader, writer)
    return dest


def install_from_file(source: str | Path, dest: Path | None = None) -> Path:
    """Yerel bir mihomo dosyası (gzip'li olabilir) kurar."""
    source = Path(source).expanduser()
    if not source.is_file():
        raise InstallError(f"dosya bulunamadı: {source}")
    dest = dest or (INSTALL_DIR / "mihomo")
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp) / "mihomo"
        if source.suffix == ".gz":
            _extract_gz(source, work)
        else:
            shutil.copy2(source, work)
        return _place_binary(work, dest)


def _place_binary(binary: Path, dest: Path) -> Path:
    if not os.access(dest.parent, os.W_OK) and os.geteuid() != 0:
        raise InstallError(
            f"{dest.parent} dizinine yazma izni yok. `sudo ruzgar install-mihomo` deneyin "
            f"veya --dest ~/.local/bin/mihomo kullanın."
        )
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(binary, dest)
    dest.chmod(dest.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    # sürüm kontrolü
    proc = run([str(dest), "-v"])
    if proc.returncode != 0:
        raise InstallError(f"indirilen dosya çalıştırılamadı: {proc.stderr[:200]}")
    return dest


def install_from_github(
    version: str | None = None,
    dest: Path | None = None,
    log: Callable[[str], None] = print,
) -> Path:
    arch = detect_arch()
    version = version or latest_version()
    url = github_download_url(version, arch)
    dest = dest or (INSTALL_DIR / "mihomo")
    log(f"mihomo v{version} indiriliyor: {url}")
    with tempfile.TemporaryDirectory() as tmp:
        archive = Path(tmp) / "mihomo.gz"
        _download(url, archive)
        binary = _extract_gz(archive, Path(tmp) / "mihomo")
        return _place_binary(binary, dest)


def install_from_npm(
    dest: Path | None = None, log: Callable[[str], None] = print
) -> Path:
    """GitHub erişilemezse npm paketinden kurar."""
    arch = detect_arch()
    package = NPM_PACKAGES.get((arch.goarch, "linux"))
    if not package:
        raise InstallError(f"npm yedeği bu mimari için yok: {arch.machine}")
    if not have_command("npm"):
        raise InstallError("npm bulunamadı; Node.js kurun veya --path ile yerel dosya verin")
    dest = dest or (INSTALL_DIR / "mihomo")
    log(f"npm üzerinden {package} kuruluyor")
    with tempfile.TemporaryDirectory() as tmp:
        proc = run(["npm", "install", "--no-audit", "--no-fund", "--prefix", tmp, package])
        if proc.returncode != 0:
            raise InstallError(f"npm kurulumu başarısız: {proc.stderr[-400:]}")
        binary = Path(tmp) / "node_modules" / package / "bin" / "mihomo"
        if not binary.is_file():
            raise InstallError("npm paketinde mihomo dosyası bulunamadı")
        return _place_binary(binary, dest)


def install(
    source: str | Path | None = None,
    version: str | None = None,
    dest: Path | None = None,
    allow_npm: bool = True,
    log: Callable[[str], None] = print,
) -> Path:
    """Tüm yolları sırayla dener ve ilk başarılı olanı döndürür."""
    dest = dest or (INSTALL_DIR / "mihomo")
    if source:
        return install_from_file(source, dest)

    errors: list[str] = []
    try:
        return install_from_github(version, dest, log)
    except Exception as exc:  # noqa: BLE001 - yedek yola geçiyoruz
        errors.append(f"GitHub: {exc}")
        log(f"GitHub indirmesi başarısız ({exc}); yedek kaynak deneniyor…")

    if allow_npm:
        try:
            return install_from_npm(dest, log)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"npm: {exc}")

    raise InstallError(
        "mihomo kurulamadı. Ayrıntılar:\n  " + "\n  ".join(errors) +
        "\n\nElle kurulum: https://github.com/MetaCubeX/mihomo/releases adresinden "
        "mihomo-linux-amd64-compatible-*.gz indirip `sudo ruzgar install-mihomo --path <dosya>` "
        "komutunu kullanın."
    )


def mihomo_version(binary: Path) -> str:
    proc = run([str(binary), "-v"])
    return (proc.stdout or proc.stderr).strip()


def check_mihomo_config(binary: Path, config_path: Path) -> tuple[bool, str]:
    """``mihomo -t`` ile yapılandırmayı doğrular."""
    proc = subprocess.run(
        [str(binary), "-t", "-f", str(config_path)],
        capture_output=True,
        text=True,
        timeout=60,
    )
    output = (proc.stdout + proc.stderr).strip()
    return proc.returncode == 0, output
