# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
"""CLI davranışı ve tanılama testleri."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from ruzgar import cli
from ruzgar.config_gen import ConfigError
from ruzgar.diagnostics import Report, check_split
from ruzgar.warp import WarpAccount, WarpPeer
from ruzgar.wgcrypto import generate_keypair


@pytest.fixture()
def home(tmp_path) -> Path:
    return tmp_path / "cfg"


def _account() -> WarpAccount:
    keys = generate_keypair()
    return WarpAccount(
        private_key=keys.private_key,
        public_key=keys.public_key,
        address_v4="172.16.0.2/32",
        address_v6="",
        peer=WarpPeer(public_key="peerkey", endpoint="engage.cloudflareclient.com", port=2408),
        device_id="dev",
        access_token="tok",
    )


def test_version_flag(capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(["--version"])
    assert exc.value.code == 0
    assert "ruzgar" in capsys.readouterr().out


def test_setup_requires_account(home, capsys):
    code = cli.main(["--config-dir", str(home), "setup"])
    assert code == 2
    assert "WARP hesabı bulunamadı" in capsys.readouterr().err


def test_setup_writes_config(home, capsys):
    home.mkdir(parents=True, exist_ok=True)
    (home / "warp-account.json").write_text(json.dumps(_account().to_dict()))
    code = cli.main(["--config-dir", str(home), "setup", "--skip-verify"])
    assert code == 0
    config_text = (home / "config.yaml").read_text()
    assert "0.0.0.0/0" not in config_text.split("inet4-route-address")[1].split("dns:")[0]
    assert "discord.com" in config_text
    assert "MATCH,DIRECT" in config_text


def test_setup_rejects_bad_service(home, capsys):
    home.mkdir(parents=True, exist_ok=True)
    (home / "warp-account.json").write_text(json.dumps(_account().to_dict()))
    code = cli.main(["--config-dir", str(home), "setup", "--services", "hulu"])
    assert code == 2
    assert "bilinmeyen servis" in capsys.readouterr().err


def test_import_wgcf(home, tmp_path, capsys):
    profile = tmp_path / "wgcf-profile.conf"
    keys = generate_keypair()
    profile.write_text(
        "[Interface]\n"
        f"PrivateKey = {keys.private_key}\n"
        "Address = 172.16.0.2/32\n"
        "Address = 2606:4700:110::1/128\n"
        "DNS = 1.1.1.1\n"
        "MTU = 1280\n"
        "\n[Peer]\n"
        "PublicKey = peer-public-key\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = engage.cloudflareclient.com:2408\n"
    )
    code = cli.main(["--config-dir", str(home), "import-wgcf", str(profile)])
    assert code == 0
    data = json.loads((home / "warp-account.json").read_text())
    assert data["private_key"] == keys.private_key
    assert data["public_key"] == keys.public_key
    assert data["address_v4"] == "172.16.0.2/32"
    assert data["address_v6"] == "2606:4700:110::1/128"
    assert data["peer"]["endpoint"] == "engage.cloudflareclient.com"
    assert data["peer"]["port"] == 2408
    # dosya izinleri sadece sahibinde
    assert (home / "warp-account.json").stat().st_mode & 0o077 == 0


def test_import_wgcf_missing_file(home, capsys):
    code = cli.main(["--config-dir", str(home), "import-wgcf", "/yok/boyle/dosya.conf"])
    assert code == 2
    assert "bulunamadı" in capsys.readouterr().err


def test_import_wgcf_incomplete_profile(home, tmp_path, capsys):
    profile = tmp_path / "bad.conf"
    profile.write_text("[Interface]\n")
    code = cli.main(["--config-dir", str(home), "import-wgcf", str(profile)])
    assert code == 2


def test_status_reports_missing_tunnel(home, capsys):
    code = cli.main(["--config-dir", str(home), "status"])
    assert code == 0
    out = capsys.readouterr().out
    assert "kapalı" in out


def test_services_lists_known(home, capsys):
    assert cli.main(["services"]) == 0
    out = capsys.readouterr().out
    assert "discord:" in out and "roblox:" in out


def test_start_without_config_fails(home, capsys):
    code = cli.main(["--config-dir", str(home), "start"])
    assert code == 1
    assert "yapılandırma" in capsys.readouterr().err.lower()


def test_report_rendering():
    report = Report()
    report.add("iyi", True, "detay")
    report.add("kötü", False)
    text = report.render()
    assert "✓ iyi: detay" in text
    assert "✗ kötü" in text
    assert report.ok is False


def test_report_ok_when_all_pass():
    report = Report()
    report.add("a", True)
    assert report.ok


def test_check_split_without_config(home):
    report = check_split(base=home)
    assert not report.ok


def test_check_split_valid_config(home):
    home.mkdir(parents=True, exist_ok=True)
    (home / "warp-account.json").write_text(json.dumps(_account().to_dict()))
    assert cli.main(["--config-dir", str(home), "setup", "--skip-verify"]) == 0
    report = check_split(base=home)
    labels = {c.label: c.ok for c in report.checks}
    assert labels["Yalnızca servis CIDR'leri rotada"] is True
    assert labels["DNS whitelist fake-ip"] is True
    assert labels["Kural sonu MATCH,DIRECT"] is True


def test_config_error_is_caught(home, monkeypatch, capsys):
    home.mkdir(parents=True, exist_ok=True)
    (home / "warp-account.json").write_text(json.dumps(_account().to_dict()))

    def boom(*_a, **_kw):
        raise ConfigError("kasıtlı hata")

    monkeypatch.setattr(cli.config_gen, "build_config", boom)
    code = cli.main(["--config-dir", str(home), "setup", "--skip-verify"])
    assert code == 2
    assert "kasıtlı hata" in capsys.readouterr().err


def test_config_dir_env(monkeypatch, tmp_path):
    from ruzgar.paths import config_dir

    monkeypatch.setenv("RUZGAR_HOME", str(tmp_path / "envdir"))
    assert config_dir() == tmp_path / "envdir"
    assert config_dir(explicit=tmp_path / "explicit").name == "explicit"


def test_find_mihomo_returns_none_when_nothing_exists(tmp_path, monkeypatch):
    from ruzgar import paths

    monkeypatch.delenv("RUZGAR_MIHOMO", raising=False)
    monkeypatch.setenv("PATH", "/nonexistent")
    monkeypatch.setattr(paths.shutil, "which", lambda _name: None)
    monkeypatch.setattr(paths.Path, "home", classmethod(lambda cls: tmp_path / "yok"))
    # sistem yollarındaki gerçek kurulumu da etkisizleştir
    monkeypatch.setattr(paths.os.path if False else paths, "_SYSTEM_CANDIDATES", [], raising=False)
    assert paths.find_mihomo(tmp_path / "nope") is None


def test_find_mihomo_finds_executable(tmp_path):
    from ruzgar.paths import find_mihomo

    fake = tmp_path / "mihomo"
    fake.write_text("#!/bin/sh\necho hi\n")
    fake.chmod(0o755)
    assert find_mihomo(fake) == fake


def test_report_skipped_does_not_fail():
    report = Report()
    report.add("a", True)
    report.add("b", True, "ölçülemedi", skipped=True)
    assert report.ok
    assert "○ b" in report.render()


def test_report_failed_check_still_fails():
    report = Report()
    report.add("a", True)
    report.add("b", False, skipped=False)
    assert not report.ok


def test_stop_without_permission_explains(monkeypatch, tmp_path):
    import os as _os

    from ruzgar import runner
    from ruzgar.paths import config_dir

    (tmp_path / "mihomo.pid").write_text("1")

    def deny(_pid, _sig):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(_os, "kill", deny)
    with pytest.raises(runner.RunError, match="sudo ruzgar stop"):
        runner.stop(tmp_path)


def test_alive_permission_error_counts_as_alive(monkeypatch):
    import os as _os

    from ruzgar import runner

    def deny(_pid, _sig):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(_os, "kill", deny)
    assert runner._alive(1234) is True


def test_alive_missing_process(monkeypatch):
    import os as _os

    from ruzgar import runner

    def gone(_pid, _sig):
        raise ProcessLookupError(3, "No such process")

    monkeypatch.setattr(_os, "kill", gone)
    assert runner._alive(1234) is False


def test_extract_ip_variants():
    from ruzgar.runner import _extract_ip

    assert _extract_ip("ip=88.1.2.3\nloc=TR") == "88.1.2.3"
    assert _extract_ip("88.1.2.3\n") == "88.1.2.3"
    assert _extract_ip("<html>hata</html>") == ""
    assert _extract_ip("") == ""


# --- wgcf içe aktarma dayanıklılığı ---------------------------------------

def test_import_wgcf_tolerates_missing_padding(home, tmp_path, capsys):
    """Elle düzenlenmiş profillerde son '=' düşebiliyor; çökmemeli."""
    from ruzgar.wgcrypto import generate_keypair

    keys = generate_keypair()
    kesik = keys.private_key.rstrip("=")
    profile = tmp_path / "kesik.conf"
    profile.write_text(
        "[Interface]\n"
        f"PrivateKey = {kesik}\n"
        "Address = 172.16.0.2/32\n"
        "[Peer]\n"
        "PublicKey = k\n"
        "Endpoint = engage.cloudflareclient.com:2408\n"
    )
    assert cli.main(["--config-dir", str(home), "import-wgcf", str(profile)]) == 0
    data = json.loads((home / "warp-account.json").read_text())
    assert data["public_key"] == keys.public_key


def test_import_wgcf_rejects_bad_key_cleanly(home, tmp_path, capsys):
    profile = tmp_path / "bozuk.conf"
    profile.write_text(
        "[Interface]\nPrivateKey = bu-gecerli-degil\n"
        "Address = 172.16.0.2/32\n[Peer]\nPublicKey = k\n"
        "Endpoint = engage.cloudflareclient.com:2408\n"
    )
    code = cli.main(["--config-dir", str(home), "import-wgcf", str(profile)])
    assert code == 2
    err = capsys.readouterr().err
    assert "PrivateKey geçersiz" in err
    assert "Traceback" not in err


def test_setup_accepts_warp_port_override(home, capsys):
    from ruzgar.warp import WarpAccount, WarpPeer
    from ruzgar.wgcrypto import generate_keypair

    keys = generate_keypair()
    home.mkdir(parents=True, exist_ok=True)
    acc = WarpAccount(
        private_key=keys.private_key, public_key=keys.public_key,
        address_v4="172.16.0.2/32", address_v6="",
        peer=WarpPeer(public_key="k", endpoint="e", port=2408),
        device_id="d", access_token="t",
    )
    (home / "warp-account.json").write_text(json.dumps(acc.to_dict()))
    assert cli.main(["--config-dir", str(home), "setup", "--skip-verify",
                     "--warp-port", "500"]) == 0
    text = (home / "config.yaml").read_text()
    assert "port: 500" in text


# --- hız karşılaştırma ----------------------------------------------------

def test_speed_via_parses_curl_output(monkeypatch):
    from ruzgar import runner

    class Proc:
        returncode = 0
        stdout = "1250000,1.0"   # 1.25 MB / 1 sn = 10 Mbps
        stderr = ""

    monkeypatch.setattr(runner, "have_command", lambda _c: True)
    monkeypatch.setattr(runner, "run", lambda *a, **k: Proc())
    assert runner._speed_via("https://x", None) == pytest.approx(10.0, rel=0.01)


def test_speed_via_returns_zero_on_failure(monkeypatch):
    from ruzgar import runner

    class Proc:
        returncode = 7
        stdout = ""
        stderr = "fail"

    monkeypatch.setattr(runner, "have_command", lambda _c: True)
    monkeypatch.setattr(runner, "run", lambda *a, **k: Proc())
    assert runner._speed_via("https://x", None) == 0.0


def test_speed_via_without_curl(monkeypatch):
    from ruzgar import runner

    monkeypatch.setattr(runner, "have_command", lambda _c: False)
    assert runner._speed_via("https://x", None) == 0.0


def test_warp_speed_uses_probe_port(monkeypatch):
    from ruzgar import runner

    captured = {}

    monkeypatch.setattr(runner, "have_command", lambda _c: True)

    def fake_run(cmd, **kw):
        captured["cmd"] = cmd
        class P:
            returncode = 0
            stdout = "100,2.0"
        return P()

    monkeypatch.setattr(runner, "run", fake_run)
    runner.warp_speed(port=7891)
    joined = " ".join(captured["cmd"])
    assert "socks5h://127.0.0.1:7891" in joined
