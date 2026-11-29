# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""Dosya yolları, izinler ve küçük yardımcılar."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

APP_NAME = "ruzgar"
DEFAULT_CONFIG_DIR = Path.home() / ".config" / APP_NAME
SYSTEM_CONFIG_DIR = Path("/etc") / APP_NAME


def config_dir(explicit: str | Path | None = None) -> Path:
    """Yapılandırma dizini: ``--config-dir`` > ``$RUZGAR_HOME`` > ~/.config/ruzgar"""
    if explicit:
        return Path(explicit).expanduser()
    env = os.environ.get("RUZGAR_HOME")
    if env:
        return Path(env).expanduser()
    return DEFAULT_CONFIG_DIR


def account_path(base: Path) -> Path:
    return base / "warp-account.json"


def mihomo_config_path(base: Path) -> Path:
    return base / "config.yaml"


def log_path(base: Path) -> Path:
    return base / "mihomo.log"


def ensure_dir(path: Path, mode: int = 0o700) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(path, mode)
    except PermissionError:  # pragma: no cover
        pass
    return path


def is_root() -> bool:
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - Windows
        return False


def have_command(name: str) -> bool:
    return shutil.which(name) is not None


#: Yaygın kurulum yerleri (testlerde etkisizleştirilebilir)
_SYSTEM_CANDIDATES = (
    "/usr/local/bin/mihomo",
    "/usr/bin/mihomo",
    "~/.local/bin/mihomo",
)


def find_mihomo(explicit: str | Path | None = None) -> Path | None:
    """mihomo çekirdeğini bul: --mihomo > $RUZGAR_MIHOMO > PATH > /usr/local/bin."""
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit).expanduser())
    env = os.environ.get("RUZGAR_MIHOMO")
    if env:
        candidates.append(Path(env).expanduser())
    found = shutil.which("mihomo")
    if found:
        candidates.append(Path(found))
    candidates.extend(
        Path(p) for p in _SYSTEM_CANDIDATES
    )
    for candidate in candidates:
        candidate = candidate.expanduser()
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    return None


def run(cmd: list[str], **kwargs) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, **kwargs)


def require_root(action: str = "bu işlem") -> None:
    if not is_root():
        raise PermissionError(
            f"{action} için yönetici (root) yetkisi gerekiyor. "
            "`sudo ruzgar ...` şeklinde çalıştırın."
        )


def python_version_ok(minimum: tuple[int, int] = (3, 10)) -> bool:
    return sys.version_info >= minimum
