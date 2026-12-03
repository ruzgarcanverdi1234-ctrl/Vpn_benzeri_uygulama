#!/usr/bin/env bash
# Copyright (c) 2026 Rüzgar Canverdi — MIT License (bkz. LICENSE)
#
# Rüzgâr — tek dosyalık başlatıcı.
#
# Ne yapar? mihomo çekirdeğini kurar, ücretsiz Cloudflare WARP hesabı açar,
# yapılandırmayı üretir ve tüneli başlatır. Tekrar çalıştırmak zararsızdır:
# var olan adımları atlar.
#
# Kullanım:
#   ./ruzgar.sh              → menü (veya hiç menü yoksa: kur + başlat)
#   ./ruzgar.sh baslat       → kur + başlat
#   ./ruzgar.sh durdur       → tüneli kapat
#   ./ruzgar.sh durum        → durum + doğrulama
#   ./ruzgar.sh test         → bağlantı/hız testi
#   ./ruzgar.sh kisayol      → masaüstüne tıklanabilir kısayol koy
#   ./ruzgar.sh kaldir       → tüneli kapat + servisi sök (dosyalar kalır)
#
# Seçenekler:
#   --mihomo-yol <dosya>   yerel mihomo çekirdeği kullan
#   --sessiz               ilerleme çubuklarını gösterme

set -uo pipefail

# ---------------------------------------------------------------------------
# görünüm
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; C=$'\033[36m'; N=$'\033[0m'
else
    B=""; G=""; R=""; Y=""; C=""; N=""
fi

ok()   { printf '%s✓%s %s\n' "$G" "$N" "$*"; }
err()  { printf '%s✗%s %s\n' "$R" "$N" "$*" >&2; }
warn() { printf '%s!%s %s\n' "$Y" "$N" "$*"; }
step() { printf '\n%s▶ %s%s\n' "$B" "$*" "$N"; }
info() { printf '  %s\n' "$*"; }

pause_if_tty() {
    if [ -t 0 ]; then
        printf '\n%sDevam etmek için Enter...%s' "$C" "$N"
        read -r _ || true
    fi
}

# ---------------------------------------------------------------------------
# konum ve ortam
# ---------------------------------------------------------------------------
PROJE_DIZINI="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJE_DIZINI" || { err "Proje dizinine girilemedi: $PROJE_DIZINI"; exit 1; }

# Yapılandırma dizini: kullanıcının evinde kalsın (root'un evine gitmesin).
# sudo -E ile aktarıldığı için root de aynı yeri görür.
export RUZGAR_HOME="${RUZGAR_HOME:-$HOME/.config/ruzgar}"
VENV="$PROJE_DIZINI/.venv"
MIHOMO_YOL=""
SESSIZ=0

SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    SUDO="sudo"
fi

# ---------------------------------------------------------------------------
# yardımcılar
# ---------------------------------------------------------------------------
komut_var() { command -v "$1" >/dev/null 2>&1; }

sudo_hazirla() {
    if [ -n "$SUDO" ]; then
        if ! sudo -n true 2>/dev/null; then
            info "Yönetici (root) şifreni gireceksin — TUN arayüzü için gerekli."
            if ! sudo -v; then
                err "Yönetici yetkisi alınamadı. İptal."
                return 1
            fi
        fi
    fi
    return 0
}

# root olarak, kullanıcının ortamıyla çalıştır
root_calistir() { $SUDO -E env "RUZGAR_HOME=$RUZGAR_HOME" "$@"; }

venv_python() { printf '%s/bin/python' "$VENV"; }

# ---------------------------------------------------------------------------
# 1) Python kontrolü ve sanal ortam
# ---------------------------------------------------------------------------
python_hazirla() {
    step "Python kontrol ediliyor"

    local py=""
    for aday in python3 python3.13 python3.12 python3.11 python3.10; do
        if komut_var "$aday"; then py="$aday"; break; fi
    done
    if [ -z "$py" ]; then
        err "python3 bulunamadı."
        info "Kur: sudo apt install python3 python3-venv"
        return 1
    fi
    ok "$($py --version 2>&1) bulundu"

    if [ -x "$(venv_python)" ]; then
        ok "Sanal ortam hazır: .venv"
        return 0
    fi

    info "Sanal ortam oluşturuluyor (.venv)…"
    if ! "$py" -m venv "$VENV" 2>/dev/null; then
        warn "venv oluşturulamadı — python3-venv eksik olabilir, kurmayı deniyorum"
        if komut_var apt-get && [ -n "$SUDO" ]; then
            sudo apt-get install -y python3-venv >/dev/null 2>&1 || true
        fi
        if ! "$py" -m venv "$VENV" 2>/dev/null; then
            err "Sanal ortam oluşturulamadı."
            info "Elle kurulum: sudo apt install python3-venv"
            return 1
        fi
    fi
    ok "Sanal ortam oluşturuldu"
}

pip_hazirla() {
    step "Gerekli Python paketleri kuruluyor"
    local py; py="$(venv_python)"
    if ! "$py" -c "import cryptography, yaml" 2>/dev/null; then
        info "cryptography + PyYAML indiriliyor…"
        if ! "$py" -m pip install --quiet --upgrade pip 2>/dev/null; then
            warn "pip güncellenemedi, devam ediliyor"
        fi
        if ! "$py" -m pip install --quiet cryptography PyYAML; then
            err "Paketler kurulamadı. İnternet bağlantını kontrol et."
            return 1
        fi
    fi
    # projeyi geliştirme modunda kur (ruzgar komutu .venv/bin içine gelir)
    if ! "$py" -m pip install --quiet -e "$PROJE_DIZINI" 2>/dev/null; then
        warn "Proje kurulumu atlandı (paketler zaten yeterli olabilir)"
    fi
    ok "Paketler hazır"
}

ruzgar_calistir() {
    "$(venv_python)" -m ruzgar "$@"
}

# ---------------------------------------------------------------------------
# 2) mihomo çekirdeği
# ---------------------------------------------------------------------------
mihomo_kur() {
    step "mihomo çekirdeği kontrol ediliyor"

    # öncelik: --mihomo-yol > $RUZGAR_MIHOMO > PATH
    if [ -n "$MIHOMO_YOL" ]; then
        if [ -f "$MIHOMO_YOL" ]; then
            export RUZGAR_MIHOMO="$(cd -- "$(dirname -- "$MIHOMO_YOL")" && pwd)/$(basename -- "$MIHOMO_YOL")"
            chmod +x "$RUZGAR_MIHOMO" 2>/dev/null || true
            ok "Yerel çekirdek kullanılacak: $RUZGAR_MIHOMO"
            return 0
        fi
        err "Belirtilen mihomo dosyası yok: $MIHOMO_YOL"
        return 1
    fi
    if [ -n "${RUZGAR_MIHOMO:-}" ] && [ -x "${RUZGAR_MIHOMO}" ]; then
        ok "Çekirdek hazır: $RUZGAR_MIHOMO"
        return 0
    fi
    if komut_var mihomo; then
        ok "Çekirdek hazır: $(command -v mihomo)"
        return 0
    fi

    info "mihomo indiriliyor (GitHub → erişilemezse otomatik npm yedeği)…"
    sudo_hazirla || return 1
    if ! root_calistir "$(venv_python)" -m ruzgar install-mihomo; then
        err "mihomo kurulamadı."
        info "Elle: https://github.com/MetaCubeX/mihomo/releases adresinden"
        info "      mihomo-linux-amd64-compatible-*.gz indirip şunu çalıştır:"
        info "      ./ruzgar.sh baslat --mihomo-yol <indirdiğin-dosya>"
        return 1
    fi
    ok "mihomo kuruldu"
}

# ---------------------------------------------------------------------------
# 3) WARP hesabı
# ---------------------------------------------------------------------------
hesap_hazirla() {
    step "Cloudflare WARP hesabı"
    if [ -f "$RUZGAR_HOME/warp-account.json" ]; then
        ok "Hesap zaten var — atlanıyor"
        return 0
    fi
    info "Ücretsiz WARP hesabı açılıyor (30 saniye sürer)…"
    if ruzgar_calistir register; then
        ok "Hesap oluşturuldu"
        return 0
    fi
    err "Otomatik kayıt başarısız oldu."
    info "Bu bir ağ/TLS engeli olabilir. İki seçeneğin var:"
    info "  1) wgcf ile:  wgcf register --accept-tos && wgcf generate"
    info "     sonra:      ./ruzgar.sh baslat   (profili otomatik arar)"
    info "  2) Tekrar dene (bazen geçici olur)"
    return 1
}

# wgcf profili varsa otomatik içe aktar
wgcf_otomatik_al() {
    local aday
    for aday in "$PROJE_DIZINI/wgcf-profile.conf" "$HOME/wgcf-profile.conf"; do
        if [ -f "$aday" ] && [ ! -f "$RUZGAR_HOME/warp-account.json" ]; then
            info "wgcf profili bulundu, içe aktarılıyor: $aday"
            ruzgar_calistir import-wgcf "$aday" && return 0
        fi
    done
    return 1
}

# ---------------------------------------------------------------------------
# 4) yapılandırma
# ---------------------------------------------------------------------------
yapilandir() {
    step "Tünel yapılandırması üretiliyor"
    if ruzgar_calistir setup "$@"; then
        ok "Yapılandırma hazır"
        return 0
    fi
    err "Yapılandırma üretilemedi"
    return 1
}

# ---------------------------------------------------------------------------
# komutlar
# ---------------------------------------------------------------------------
komut_baslat() {
    local ek=("$@")
    python_hazirla || { pause_if_tty; return 1; }
    pip_hazirla    || { pause_if_tty; return 1; }
    mihomo_kur     || { pause_if_tty; return 1; }

    if [ ! -f "$RUZGAR_HOME/warp-account.json" ]; then
        if ! hesap_hazirla; then
            wgcf_otomatik_al || { pause_if_tty; return 1; }
        fi
    fi

    yapilandir "${ek[@]}" || { pause_if_tty; return 1; }

    step "Tünel başlatılıyor"
    sudo_hazirla || { pause_if_tty; return 1; }

    # zaten çalışıyorsa önce durdur (yeniden başlatma)
    if [ -f "$RUZGAR_HOME/mihomo.pid" ] && root_calistir "$(venv_python)" -m ruzgar status >/dev/null 2>&1; then
        root_calistir "$(venv_python)" -m ruzgar stop >/dev/null 2>&1 || true
    fi

    # eski yapılandırma (zorla-WARP kanalı olmayan) varsa yenile
    if [ -f "$RUZGAR_HOME/config.yaml" ] && ! grep -q "warp-probe" "$RUZGAR_HOME/config.yaml"; then
        warn "Eski yapılandırma bulundu — güncelleniyor"
        ruzgar_calistir setup >/dev/null 2>&1 || true
    fi

    if ! root_calistir "$(venv_python)" -m ruzgar start; then
        err "Tünel başlatılamadı."
        info "Günlük:  $RUZGAR_HOME/mihomo.log"
        pause_if_tty
        return 1
    fi
    ok "Tünel çalışıyor"

    step "Doğrulama"
    ruzgar_calistir status --check || true

    printf '\n%sBitti!%s Discord ve Roblox artık tünelden gidiyor, geri kalan her şey tam hızda.\n' "$G$B" "$N"
    printf 'Kapatmak için:  %s./ruzgar.sh durdur%s\n' "$C" "$N"
    pause_if_tty
    return 0
}

komut_durdur() {
    step "Tünel durduruluyor"
    sudo_hazirla || return 1
    if root_calistir "$(venv_python)" -m ruzgar stop; then
        ok "Tünel kapandı — tüm trafik yine doğrudan gidiyor"
    else
        err "Durdurulamadı"
        return 1
    fi
}

komut_durum() {
    python_hazirla >/dev/null || return 1
    ruzgar_calistir status --check
}

komut_test() {
    python_hazirla >/dev/null || return 1
    ruzgar_calistir test
}

komut_kisayol() {
    step "Masaüstü kısayolları oluşturuluyor"
    local betik; betik="$PROJE_DIZINI/ruzgar.sh"
    local masaustu=""
    for aday in "$HOME/Masaüstü" "$HOME/Desktop"; do
        [ -d "$aday" ] && masaustu="$aday" && break
    done

    kur_kisayol() {
        local hedef="$1" ad="$2" komut="$3" ikon="$4"
        cat > "$hedef" <<EOF
[Desktop Entry]
Type=Application
Version=1.0
Name=$ad
Comment=Rüzgâr — sadece Discord/Roblox trafiğini tüneller
Exec=$komut
Icon=$ikon
Terminal=true
Categories=Network;
EOF
        chmod +x "$hedef"
        # GNOME/Nautilus: "güvenilir" olarak işaretle ki çift tıkla çalışsın
        if komut_var gio; then
            gio set "$hedef" metadata::trusted true >/dev/null 2>&1 || true
        fi
    }

    local hedef_dizin="$HOME/.local/share/applications"
    mkdir -p "$hedef_dizin"
    kur_kisayol "$hedef_dizin/ruzgar-baslat.desktop" "Rüzgâr Başlat" \
        "bash -c '\"$betik\" baslat; exec bash'" "network-vpn"
    kur_kisayol "$hedef_dizin/ruzgar-durdur.desktop" "Rüzgâr Durdur" \
        "bash -c '\"$betik\" durdur; sleep 2'" "network-vpn-disconnected"
    kur_kisayol "$hedef_dizin/ruzgar-durum.desktop" "Rüzgâr Durum" \
        "bash -c '\"$betik\" durum; exec bash'" "utilities-system-monitor"
    ok "Uygulama menüsüne eklendi (Rüzgâr Başlat / Durdur / Durum)"

    if [ -n "$masaustu" ]; then
        kur_kisayol "$masaustu/Ruzgar-Baslat.desktop" "Rüzgâr Başlat" \
            "bash -c '\"$betik\" baslat; exec bash'" "network-vpn"
        ok "Masaüstüne kısayol kondu: $masaustu/Ruzgar-Baslat.desktop"
        warn "İlk tıklamada 'Güvenilir olarak işaretle' / 'Allow launching' çıkabilir — onayla."
    else
        warn "Masaüstü klasörü bulunamadı; uygulama menüsünden açabilirsin"
    fi
    info "Uygulama menüsünde 'Rüzgâr' diye arayabilirsin."
    pause_if_tty
}

komut_kaldir() {
    step "Tünel kapatılıyor"
    sudo_hazirla || true
    root_calistir "$(venv_python)" -m ruzgar stop >/dev/null 2>&1 || true
    root_calistir "$(venv_python)" -m ruzgar uninstall-service >/dev/null 2>&1 || true
    rm -f "$HOME/.local/share/applications/ruzgar-"*.desktop 2>/dev/null || true
    ok "Tünel ve servis kaldırıldı"
    info "Hesap ve yapılandırma korundu: $RUZGAR_HOME"
    info "Tamamen silmek için: rm -rf \"$RUZGAR_HOME\" .venv"
}

komut_servis() {
    step "Sistem servisi kuruluyor (önyüklemede otomatik başlar)"
    sudo_hazirla || return 1
    if root_calistir "$(venv_python)" -m ruzgar install-service; then
        root_calistir systemctl enable --now ruzgar && ok "Servis etkin: ruzgar"
        info "Durum: sudo systemctl status ruzgar"
    else
        err "Servis kurulamadı"
        return 1
    fi
}

# ---------------------------------------------------------------------------
# menü
# ---------------------------------------------------------------------------
menu() {
    printf '\n%s╔══════════════════════════════════════════════════════════╗%s\n' "$B" "$N"
    printf '%s║%s  %sRüzgâr%s — Discord + Roblox, hız düşmeden                %s║%s\n' "$B" "$N" "$G$B" "$N" "$B" "$N"
    printf '%s╚══════════════════════════════════════════════════════════╝%s\n' "$B" "$N"
    printf '  1) Kur ve başlat        (ilk kullanım)\n'
    printf '  2) Durdur\n'
    printf '  3) Durum göster         (gerçekten split mi?)\n'
    printf '  4) Bağlantı testi\n'
    printf '  5) Masaüstüne kısayol koy\n'
    printf '  6) Önyüklemede otomatik başlat (systemd)\n'
    printf '  0) Çıkış\n\n'
    printf 'Seçim: '
    local secim
    read -r secim || exit 0
    case "$secim" in
        1) komut_baslat ;;
        2) komut_durdur ;;
        3) komut_durum ;;
        4) komut_test ;;
        5) komut_kisayol ;;
        6) komut_servis ;;
        0|"") exit 0 ;;
        *) err "Geçersiz seçim: $secim" ;;
    esac
}

# ---------------------------------------------------------------------------
# argüman ayrıştırma
# ---------------------------------------------------------------------------
KOMUT=""
while [ $# -gt 0 ]; do
    case "$1" in
        --mihomo-yol) MIHOMO_YOL="${2:-}"; shift 2 ;;
        --sessiz) SESSIZ=1; shift ;;
        -h|--help|yardim|help)
            awk 'NR>=4 && /^# Seçenekler:/{exit} NR>=4' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
            exit 0 ;;
        -*) err "Bilinmeyen seçenek: $1"; exit 2 ;;
        *) KOMUT="$1"; shift ;;
    esac
done

case "${KOMUT:-}" in
    "")            if [ -t 0 ]; then menu; else komut_baslat; fi ;;
    baslat|başlat|start|kur) komut_baslat ;;
    durdur|stop|kapat)       komut_durdur ;;
    durum|status)            komut_durum ;;
    test)                    komut_test ;;
    kisayol|kısayol|shortcut) komut_kisayol ;;
    servis|service)          komut_servis ;;
    kaldir|kaldır|uninstall) komut_kaldir ;;
    *) err "Bilinmeyen komut: $KOMUT"; info "Yardım için: ./ruzgar.sh --help"; exit 2 ;;
esac
