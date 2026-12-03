# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""mihomo sürecini yönetme: başlat, durdur, durum, geçici yükseltme."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from .paths import (
    config_dir,
    find_mihomo,
    have_command,
    is_root,
    log_path,
    mihomo_config_path,
    run,
)


class RunError(RuntimeError):
    pass


#: Kuralları atlayıp her şeyi WARP'a sokan kanal (config.yaml -> listeners)
WARP_PROBE_PORT = 7891


@dataclass
class Status:
    running: bool
    pid: int | None = None
    config: Path | None = None
    core: Path | None = None
    log: Path | None = None
    note: str = ""


def pid_file(base: Path) -> Path:
    return base / "mihomo.pid"


def _read_pid(base: Path) -> int | None:
    path = pid_file(base)
    try:
        pid = int(path.read_text().strip())
    except (FileNotFoundError, ValueError):
        return None
    if not _alive(pid):
        return None
    return pid


def _alive(pid: int) -> bool:
    """Süreç yaşıyor mu?

    Root tarafından başlatılan sürece normal kullanıcı sinyal gönderemez
    (EPERM) — bu "ölü" demek değildir, bu yüzden canlı sayılır.
    """
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _cmdline(pid: int) -> str:
    try:
        return Path(f"/proc/{pid}/cmdline").read_bytes().decode("utf-8", "replace")
    except OSError:
        return ""


def _is_our_mihomo(pid: int) -> bool:
    cmd = _cmdline(pid)
    return "mihomo" in cmd


def status(base: Path | None = None) -> Status:
    base = base or config_dir()
    pid = _read_pid(base)
    return Status(
        running=pid is not None,
        pid=pid,
        config=mihomo_config_path(base) if mihomo_config_path(base).is_file() else None,
        core=find_mihomo(),
        log=log_path(base) if log_path(base).is_file() else None,
    )


def start(
    base: Path | None = None,
    core: Path | None = None,
    foreground: bool = False,
    extra_args: list[str] | None = None,
) -> Status:
    """mihomo'yu başlatır. TUN için root gerekir."""
    base = base or config_dir()
    cfg = mihomo_config_path(base)
    if not cfg.is_file():
        raise RunError(
            f"yapılandırma bulunamadı: {cfg}\nÖnce `ruzgar register` ve `ruzgar setup` çalıştırın."
        )
    binary = core or find_mihomo()
    if binary is None:
        raise RunError("mihomo çekirdeği bulunamadı. `sudo ruzgar install-mihomo` çalıştırın.")

    existing = _read_pid(base)
    if existing:
        raise RunError(f"zaten çalışıyor (pid {existing}). Durdurmak için: ruzgar stop")

    if not is_root() and not foreground:
        # TUN arayüzü oluşturmak root ister; kullanıcıyı sudo'ya yönlendir
        raise RunError(
            "TUN arayüzü için root yetkisi gerekli.\n"
            f"  sudo ruzgar start\n"
            "("
            "ya da systemd servisini kullanın: sudo systemctl start ruzgar)"
        )

    args = [str(binary), "-d", str(base), "-f", str(cfg)]
    if extra_args:
        args.extend(extra_args)

    log_path(base).parent.mkdir(parents=True, exist_ok=True)
    log_handle = log_path(base).open("ab")
    if foreground:
        log_handle.close()
        os.execv(str(binary), args)  # pragma: no cover - süreç devralınır

    pid = os.fork()
    if pid == 0:  # pragma: no cover - alt süreç
        os.setsid()
        log_handle.write(f"\n--- ruzgar: mihomo başlıyor {time.strftime('%F %T')} ---\n".encode())
        devnull = os.open(os.devnull, os.O_RDONLY)
        os.dup2(devnull, 0)
        os.dup2(log_handle.fileno(), 1)
        os.dup2(log_handle.fileno(), 2)
        try:
            os.execv(str(binary), args)
        finally:
            os._exit(127)

    log_handle.close()
    pid_file(base).write_text(str(pid))
    # çekirdeğin ayağa kalkmasını bekle
    for _ in range(50):
        if not _alive(pid):
            tail = _log_tail(base, 15)
            pid_file(base).unlink(missing_ok=True)
            raise RunError(f"mihomo başlatılamadı. Günlük:\n{tail}")
        if tunnel_device_present(cfg):
            break
        time.sleep(0.2)
    return status(base)


def read_log(base: Path, lines: int = 20) -> str:
    return _log_tail(base, lines)


def _log_tail(base: Path, lines: int = 20) -> str:
    path = log_path(base)
    if not path.is_file():
        return "(günlük yok)"
    try:
        content = path.read_text(errors="replace").splitlines()
    except OSError:
        return "(günlük okunamadı)"
    return "\n".join(content[-lines:])


def tunnel_device_present(cfg: Path) -> bool:
    """Yapılandırmadaki TUN aygıtı göründü mü? (best effort)"""
    device = "ruzgar0"
    try:
        for line in cfg.read_text(encoding="utf-8").splitlines():
            if line.strip().startswith("device:"):
                device = line.split(":", 1)[1].strip().strip("'\"")
                break
    except OSError:
        return False
    return Path(f"/sys/class/net/{device}").exists()


def stop(base: Path | None = None, timeout: float = 5.0) -> Status:
    base = base or config_dir()
    pid = _read_pid(base)
    if pid is None:
        pid_file(base).unlink(missing_ok=True)
        return status(base)
    try:
        os.kill(pid, signal.SIGTERM)
    except PermissionError as exc:
        raise RunError(
            "Tünel root tarafından başlatılmış; durdurmak için yönetici yetkisi gerekli.\n"
            "  sudo ruzgar stop"
        ) from exc
    except OSError as exc:
        raise RunError(f"süreç durdurulamadı: {exc}") from exc
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not _alive(pid):
            break
        time.sleep(0.1)
    else:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass
    pid_file(base).unlink(missing_ok=True)
    return status(base)


def restart(base: Path | None = None, core: Path | None = None) -> Status:
    stop(base)
    time.sleep(0.3)
    return start(base, core)


def logs(base: Path | None = None, lines: int = 40) -> str:
    return _log_tail(base or config_dir(), lines)


# --------------------------------------------------------------------------
# Ağ bilgisi (durum ekranı için)
# --------------------------------------------------------------------------

def tun_stats(device: str = "ruzgar0") -> dict[str, str]:
    base = Path("/sys/class/net") / device
    stats: dict[str, str] = {"device": device, "exists": str(base.exists()).lower()}
    for key, rel in (("rx_bytes", "statistics/rx_bytes"), ("tx_bytes", "statistics/tx_bytes")):
        path = base / rel
        try:
            stats[key] = path.read_text().strip()
        except OSError:
            stats[key] = "0"
    return stats


def routing_table(device: str = "ruzgar0") -> list[str]:
    proc = run(["ip", "route", "show", "dev", device])
    if proc.returncode != 0:
        return []
    return [line.strip() for line in proc.stdout.splitlines() if line.strip()]


IP_SOURCES = (
    "https://1.1.1.1/cdn-cgi/trace",   # ip= satırı
    "https://api.ipify.org",           # düz metin
    "https://ifconfig.me/ip",          # düz metin
)


def _extract_ip(text: str) -> str:
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("ip="):
            return line.split("=", 1)[1].strip()
    text = text.strip()
    if text and "<" not in text and len(text) <= 45 and " " not in text:
        return text
    return ""


def _speed_via(url: str, proxy: str | None, timeout: float = 25.0, budget: float = 6.0) -> float:
    """curl ile yaklaşık indirme hızı (Mbps). proxy=None → doğrudan."""
    if not have_command("curl"):
        return 0.0
    cmd = ["curl", "-s", "-o", "/dev/null", "-m", str(int(timeout)),
           "-w", "%{size_download},%{time_total}"]
    if proxy:
        cmd += ["--proxy", proxy]
    cmd.append(url)
    proc = run(cmd)
    if proc.returncode != 0:
        return 0.0
    try:
        size, elapsed = proc.stdout.strip().split(",")
        size_b, elapsed_s = float(size), max(float(elapsed), 0.001)
    except (ValueError, IndexError):
        return 0.0
    if size_b <= 0:
        return 0.0
    return (size_b * 8) / elapsed_s / 1_000_000


SPEED_TEST_URL = "https://speed.cloudflare.com/__down?bytes=10000000"


def direct_speed(timeout: float = 25.0) -> float:
    """Tünel DIŞI (doğrudan) indirme hızı, Mbps."""
    return _speed_via(SPEED_TEST_URL, None, timeout)


def warp_speed(timeout: float = 25.0, port: int = WARP_PROBE_PORT) -> float:
    """Zorla-WARP kanalı üzerinden indirme hızı, Mbps."""
    return _speed_via(SPEED_TEST_URL, f"socks5h://127.0.0.1:{port}", timeout)


def public_ip(timeout: float = 6.0) -> str:
    """Tünel dışı çıkış IP'si (birden çok kaynak dener)."""
    if not have_command("curl"):
        return "?"
    for url in IP_SOURCES:
        proc = run(["curl", "-s", "-m", str(int(timeout)), url])
        if proc.returncode != 0:
            continue
        address = _extract_ip(proc.stdout)
        if address:
            return address
    return "?"


def warp_ip(timeout: float = 8.0, port: int = WARP_PROBE_PORT) -> str:
    """WARP tüneli üzerinden görünen çıkış IP'si.

    'mixed-port' (7890) kurala tabidir: ölçüm adresi Discord/Roblox değilse
    MATCH,DIRECT ile doğrudan çıkar ve doğrudan IP'yi gösterir. Bu yüzden
    kuralları atlayan zorla-WARP kanalı (warp-probe, SOCKS) kullanılır.
    """
    if not have_command("curl"):
        return "?"
    for url in IP_SOURCES:
        proc = run(
            [
                "curl", "-s", "-m", str(int(timeout)),
                # socks5h: DNS de tünel tarafında çözülsün
                "--proxy", f"socks5h://127.0.0.1:{port}",
                url,
            ]
        )
        if proc.returncode != 0:
            continue
        address = _extract_ip(proc.stdout)
        if address:
            return address
    return "?"


def proxy_reachable(port: int = WARP_PROBE_PORT) -> bool:
    import socket

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(1.0)
        return sock.connect_ex(("127.0.0.1", port)) == 0


def dns_probe(domain: str = "discord.com", listen: str = "127.0.0.1:1053") -> str:
    """Yerel DNS'e sorup yanıtı döndürür (fake-ip kontrolü için)."""
    host, _, port = listen.partition(":")
    if not have_command("dig"):
        return "?"
    proc = run(
        ["dig", "+short", "+time=3", "+tries=1", "-p", port or "53", domain, f"@{host}"]
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return "?"
    answers = [line.strip() for line in proc.stdout.splitlines() if line.strip()]
    return ",".join(answers[:2])


def _unused(_: subprocess.CompletedProcess) -> None:  # pragma: no cover
    return None


def _unused2() -> None:  # pragma: no cover
    return None
