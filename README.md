# cooldpi v2

> Kurulum: `./start.sh` → menü → **1) Kur ve başlat**

**Linux için Discord ve Roblox odaklı bölünmüş tünelli (split-tunnel) ağ aracı** —
Discord ve Roblox'a girerken **hız düşmeden** çalışan, ücretsiz, VPN benzeri araç.

Klasik bir VPN tüm trafiğini uzak bir sunucudan geçirir; bu yüzden indirme hızın, oyun pingin ve yayın kaliten düşer. Rüzgâr bunu **tersine** yapar:

```
                        ┌───────────────────────────────────┐
  Discord / Roblox ────►│ yalnızca bu trafik tünele girer    │───► Cloudflare WARP (ücretsiz)
                        └───────────────────────────────────┘

  Steam, YouTube,
  tarayıcı, oyunlar  ────► doğrudan, tam hızda (rota tablosuna dokunulmaz)
```

## Neden hız düşmüyor?

Tasarımın tamamı "mümkün olduğunca az pakete dokun" ilkesine dayanıyor:

| Katman | Ne yapıyor | Sonuç |
|---|---|---|
| **Yönlendirme** | TUN arayüzüne **yalnızca** Discord/Roblox CIDR'leri + fake-ip aralığı için rota eklenir (`inet4-route-address`, ayrı tablo 2022) | `main` tablosundaki varsayılan yol **hiç değişmez** → aynı hız, aynı ping |
| **DNS** | `fake-ip` + `fake-ip-filter-mode: whitelist` | Yalnızca Discord/Roblox alan adları sahte IP alır; diğerleri **gerçek IP** ile doğrudan çözülür |
| **DNS taşıma** | `respect-rules: false` | DNS sorguları asla tünele sapmaz; ISS DNS'i kullanılır |
| **Kural** | Eşleşmeyen her şey `MATCH,DIRECT` | Güvenlik ağı: asla istemediğin trafik tünele girmez |
| **MTU** | 1280 (WARP için güvenli değer) | Parçalanma yok, ek yük minimum |

> **Hangi trafik yavaşlar, hangisi yavaşlamaz?**
> Tarayıcı, Steam, YouTube, indirmeler → **doğrudan**, tam hızında (hiç değişmez).
> Discord/Roblox → WARP'tan geçer; WARP'ın kendi tavan hızı ve gecikmesi geçerlidir.
> Yani "VPN'den yavaş" hissi sadece Discord/Roblox içindir; internetinin geri kalanı
> hiç etkilenmez. `./start.sh test` ile ikisini yan yana ölçebilirsin.

> Bu iddia test edilebilir: `sudo ruzgar status --check` çalıştır. `main` tablosunda varsayılan yolun TUN'da olmadığını ve TUN üzerindeki rotalarda `0.0.0.0/0` bulunmadığını doğrular.

### Gerçek sistemde ölçülen davranış

```
$ ip route get 162.159.140.220      # Discord
162.159.140.220 via 198.18.0.2 dev ruzgar0 table 2022 ...

$ ip route get 74.125.142.102       # Google
74.125.142.102 via 169.254.0.22 dev eth0 ...

$ dig @127.0.0.1 -p 1053 discord.com
discord.com.  1  IN  A  198.18.0.4      ← sahte IP, tünele girer

$ dig @127.0.0.1 -p 1053 google.com
google.com.  1  IN  A  74.125.142.102   ← gerçek IP, doğrudan
```

## Gereksinimler

- Linux (systemd'li dağıtımlar: Ubuntu, Debian, Fedora, Arch…)
- Python ≥ 3.10
- Root yetkisi (TUN arayüzü için)
- `iproute2` (`ip` komutu) — neredeyse tüm dağıtımlarda hazır
- İsteğe bağlı: `curl` (WARP TLS yedeği + IP testi), `dig` (DNS testi)

## En kolay yol: `start.sh` (tek dosya)

Terminalle uğraşmak istemiyorsan tek dosya yeter. Tek yaptığı şey Python
ortamını kurmak, mihomo çekirdeğini indirmek, WARP hesabı açmak ve tüneli
başlatmak — hepsi `start.sh` içinde.

```bash
chmod +x start.sh        # sadece ilk sefer
./start.sh              # menü açılır
```

Menü:

```
╔══════════════════════════════════════════════════════════╗
║  Rüzgâr — Discord + Roblox, hız düşmeden                 ║
╚══════════════════════════════════════════════════════════╝
  1) Kur ve başlat        (ilk kullanım)
  2) Durdur
  3) Durum göster         (gerçekten split mi?)
  4) Bağlantı testi
  5) Masaüstüne kısayol koy
  6) Önyüklemede otomatik başlat (systemd)
  0) Çıkış
```

### Masaüstüne tıklanabilir kısayol

```bash
./start.sh kisayol
```

Bu komut üç şey yapar:

- Uygulama menüsüne **Rüzgâr Başlat / Durdur / Durum** girişleri ekler
  (uygulama menüsünde "Rüzgâr" diye aratınca çıkar)
- Masaüstüne **`Ruzgar-Baslat.desktop`** dosyası koyar
- GNOME/Nautilus için "güvenilir" işaretini ayarlamaya çalışır

> **İlk çift tıklamada** dosya yöneticisi "Güvenilir olarak işaretle" /
> "Allow launching" diye sorabilir — bir kez onayla, sonra normal çift tıkla
> çalışır. (Bu, Linux'un masaüstü betiklerini koruma yöntemidir; kasıtlı.)

### Doğrudan komutlar

```bash
./start.sh baslat            # kur + başlat
./start.sh durdur            # kapat
./start.sh durum             # durum + doğrulama
./start.sh test              # bağlantı/hız testi
./start.sh servis            # önyüklemede otomatik başlat
./start.sh kaldir            # tüneli kapat + servisi sök
./start.sh --help            # yardım
```

mihomo'yu zaten indirdiysen yerel dosyayı gösterebilirsin:

```bash
./start.sh baslat --mihomo-yol ~/İndirilenler/mihomo
```

### `start.sh` neyi otomatik hallediyor?

| Durum | Davranış |
|---|---|
| `python3` yok | Anlaşılır hata + `apt install python3` önerisi |
| `python3-venv` yok | Kurmayı dener, olmazsa ne yapacağını söyler |
| `.venv` yok | Oluşturur, paketleri kurar |
| mihomo yok | GitHub'dan indirir, erişilemezse npm yedeğine düşer |
| Hesap yok | WARP kaydı dener; TLS engeli olursa `wgcf-profile.conf`'u **otomatik arar ve içe aktarır** |
| Yapılandırma yok | Üretir (sadece Discord + Roblox) |
| Zaten çalışıyor | Güvenle yeniden başlatır |
| Root şifresi | Sadece TUN için gerektiğinde, tek sefer sorar |

## Kurulum (adım adım)

```bash
git clone https://github.com/ruzgarcanverdi1234-ctrl/Vpn_benzeri_uygulama.git
cd Vpn_benzeri_uygulama

python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Ardından tek komut:

```bash
sudo -E .venv/bin/ruzgar up
```

`up` sırayla şunları yapar: mihomo çekirdeğini kurar → ücretsiz WARP hesabı açar →
yapılandırmayı üretir → tüneli başlatır → doğrulamayı çalıştırır.

Adım adım tercih edersen:

```bash
sudo .venv/bin/ruzgar install-mihomo   # çekirdek (GitHub→npm yedeği otomatik)
.venv/bin/ruzgar register              # WARP hesabı (root gerekmez)
.venv/bin/ruzgar setup                 # config.yaml üret
sudo .venv/bin/ruzgar start            # tüneli aç
sudo .venv/bin/ruzgar status --check   # gerçekten split mi?
```

## Kullanım

```
ruzgar register          # Cloudflare WARP hesabı oluştur (ücretsiz, anonim)
ruzgar setup             # config.yaml üret (varsayılan: discord + roblox)
ruzgar start             # tüneli başlat (sudo)
ruzgar stop              # durdur (sudo)
ruzgar restart           # yeniden başlat (sudo)
ruzgar status            # durum + TUN sayacı + rota özeti
ruzgar status --check    # "gerçekten bölünmüş mü?" doğrulaması
ruzgar test              # bağlantı + hız testleri
ruzgar logs -n 60        # çekirdek günlüğü
ruzgar services          # açık servisleri listele
ruzgar refresh           # WARP endpoint bilgilerini API'den tazele
```

### Servis seçimi

```bash
ruzgar setup --services discord              # sadece Discord
ruzgar setup --services roblox               # sadece Roblox
ruzgar setup --domain ornek.com              # ek alan adı
ruzgar setup --cidr 1.2.3.0/24               # ek IP bloğu
sudo ruzgar setup --include-uid 1000         # sadece bu kullanıcıyı tünelle
ruzgar setup --direct-dns 9.9.9.9            # tünel dışı DNS'i elle seç
```

Varsayılan olarak tünel dışı DNS, `/etc/resolv.conf`'tan okunur
(systemd-resolved stub adresi `127.0.0.53` atlanır, gerçek upstream bulunamazsa
`8.8.8.8`/`1.1.1.1` kullanılır).

## systemd (önyüklemede otomatik)

```bash
sudo ruzgar install-service
sudo systemctl enable --now ruzgar
systemctl status ruzgar
```

Servis dosyası: `packaging/systemd/ruzgar.service`.

## Doğrulama çıktısı

```
$ sudo ruzgar status --check
Rüzgâr durumu
─────────────
  tünel      : ✓ çalışıyor (pid 2887)
  TUN        : ruzgar0 — 190 CIDR rotada
  kural      : 283 satır (son: MATCH,DIRECT)

✓ TUN yapılandırılmış: aygıt=ruzgar0, stack=mixed
✓ Yalnızca servis CIDR'leri rotada: 190 blok, varsayılan yol yok
✓ DNS whitelist fake-ip: mode=fake-ip, filtre=whitelist
✓ Kural sonu MATCH,DIRECT
✓ TUN aygıtı canlı: ruzgar0
✓ Sistemde varsayılan yol TUN'da değil: ruzgar0 üzerinde 196 rota
✓ Doğrudan çıkış IP alınabiliyor: 88.xx.xx.xx
✓ WARP çıkış IP alınabiliyor: 104.xx.xx.xx

SONUÇ: ✓ bölünmüş tünel doğru çalışıyor
```

IP servislerine erişilemeyen kısıtlı ağlarda o iki satır `○` (atlandı) görünür ve
sonucu etkilemez.

## Hız: neden Proton VPN'den "yavaş" gelebilir?

Kısa cevap: **Discord/Roblox için evet, internetinin geri kalanı için hayır.**

| | Proton VPN (tam tünel) | Rüzgâr (bölünmüş) |
|---|---|---|
| Steam/YouTube/indirme hızı | Tünel tavanına düşer | **Hiç değişmez** |
| Discord ses/ping | Yüksek hızlı sunucuya bağlıysa iyi | Ücretsiz WARP tavanına bağlı |
| Trafiğin tünelden geçen kısmı | %100 | ~%2-5 |
| Kotasız | Genelde ücretli | Ücretsiz |

**Neden WARP daha yavaş olabilir:** Proton VPN ücretli aboneliğinde özel/az kullanılan
sunuculara bağlanırsın. Ücretsiz WARP ise **paylaşılan** bir Anycast ağdır; yoğun saatlerde
tavan hızı düşer ve çıkış IP'si yüzlerce kullanıcıyla ortaktır. 25 Mbps, ücretsiz WARP için
normal bir değerdir.

### Ölç: gerçekten yavaşlayan ne?

```bash
./start.sh test
```

Çıktı örneği:

```
Hız karşılaştırması
───────────────────
  Doğrudan (tarayıcı, Steam, oyunlar…):   95.0 Mbps
  WARP tüneli (Discord + Roblox)      :   25.0 Mbps
  Doğrudan kazanç                     :  +70.0 Mbps
```

Doğrudan satırı senin ISS hızındır — **tarayıcı ve indirmeler bu hızı kullanır.**
25 Mbps yalnızca Discord/Roblox akışları için geçerlidir; Discord'un sesli sohbeti
~0,1 Mbps, Roblox oyunu ~1-5 Mbps ister. 25 Mbps ikisine de fazlasıyla yeter.

### Daha hızlı WARP istiyorsan

1. **Port dene:** bazı ağlarda 2408 UDP yavaş/engelli olur.
   ```bash
   ruzgar setup --warp-port 500    # veya 1701
   ```
2. **MTU düşür:** paket parçalanması varsa hız artar.
   ```bash
   ruzgar setup --mtu 1280        # 1200 de deneyebilirsin
   ```
3. **WARP+ (ücretsiz kotayla):** WARP+'ın daha az yüklü rotalara çıkması olası.
   1.1.1.1 uygulamasından alınan lisans anahtarı `warp-account.json` içindeki
   `license_key` alanına yazılabilir (Rüzgâr bunu zaten saklıyor; `ruzgar refresh`
   sonrası yeniden kayıt gerekmez).
4. **Kabul et:** tünellenen trafik Discord/Roblox olduğu için 25 Mbps pratikte
   fark edilmez. Hızın tamamı zaten tünel dışındaki işler için.

## Discord/Roblox'a özel notlar

- **Discord sesi (UDP)** WARP üzerinden çalışır; `sniffer` açık olduğu için alan adı
  bazlı eşleşme UDP akışlarında da devreye girer.
- **Roblox oyun sunucuları** sık değişir. `ruzgar/data/roblox_cidr.json` düzenli
  güncellenmelidir; ayrıca `DOMAIN-KEYWORD,roblox` alan adı bazlı trafiği yakalar.
  Listede olmayan bir sunucu için: `ruzgar setup --cidr <IP>/32`.
- Discord/Roblox zaten doğrudan açılıyorsa tüneli kapatabilirsin: `sudo ruzgar stop`.

## Sorun giderme

| Belirti | Çözüm |
|---|---|
| `TUN arayüzü için root yetkisi gerekli` | `sudo ruzgar start` |
| `Tünel root tarafından başlatılmış` | Durdurmak için de `sudo` gerekir |
| `/dev/net/tun` yok | `sudo modprobe tun` (bazı VPS'lerde kernel modülü kapalı) |
| WARP kaydı TLS hatası veriyor | Önce otomatik `curl` yedeği denenir; yine olmazsa aşağıdaki *wgcf yedeği* |
| `mihomo` indirilemiyor | GitHub engelliyse npm yedeği devreye girer; elle: `sudo ruzgar install-mihomo --path <dosya.gz>` |
| Discord yine açılmıyor | `ruzgar logs` — `dial warp ... error` satırı varsa WARP UDP engelli olabilir |
| Roblox oyun sunucusu tünelde değil | Sunucu IP'sini `--cidr` ile ekle |
| Hız düştü | `sudo ruzgar status --check` — varsayılan yol TUN'daysa hata bildir |

### wgcf yedeği (WARP API TLS engeli olursa)

Cloudflare, WARP API'sinde TLS parmak izine bakabilir. Rüzgâr önce Android
istemcisinin başlıklarıyla `urllib`, olmazsa `curl` ile dener. İkisi de reddedilirse
`wgcf` ile hesabı bir kez oluşturup içe aktar:

```bash
wgcf register --accept-tos
wgcf generate                     # wgcf-profile.conf üretir
ruzgar import-wgcf wgcf-profile.conf
ruzgar setup
```

## Gizlilik ve sınırlar

- WARP'ın **ücretsiz** sürümü Cloudflare'e aittir; hız garantisi yoktur ama tünellenen
  trafik yalnızca Discord/Roblox olduğu için pratikte fark edilmez.
- `warp-account.json` **özel anahtarını** içerir, `chmod 600` ile saklanır ve
  `.gitignore` sayesinde depoya girmez.
- Bu araç sansür aşma/eğitim amaçlıdır; bulunduğun ülkenin yasalarına uymak senin
  sorumluluğundadır.

## Geliştirme

```bash
pip install -e ".[dev]"
pytest -q
```

Çekirdek entegrasyon testleri `mihomo -t` kullanır ve çekirdek yoksa atlanır:

```bash
npm i @pkgship/mihomo-linux-amd64
RUZGAR_MIHOMO=$PWD/node_modules/@pkgship/mihomo-linux-amd64/bin/mihomo pytest -q
```

Proje yapısı:

```
ruzgar/
├── cli.py          # komut satırı arayüzü
├── warp.py         # Cloudflare WARP kayıt API'si (urllib + curl yedeği)
├── wgcrypto.py     # X25519 anahtar üretimi
├── config_gen.py   # mihomo split-tunnel yapılandırması
├── installer.py    # mihomo çekirdeği indirme (GitHub → npm)
├── runner.py       # süreç/ağ yönetimi
├── diagnostics.py  # doğrulama ve testler
└── data/           # Discord/Roblox alan adı ve CIDR listeleri
```

## Lisans ve telif

**Copyright © 2026 Rüzgar Canverdi.** Bu proje **MIT Lisansı** ile yayınlanmıştır —
tam metin için [`LICENSE`](LICENSE) dosyasına bak.

MIT kısaca şunu demek:

| İzin var | Şart | Sorumluluk |
|---|---|---|
| Kullanmak, değiştirmek, dağıtmak, satmak, kapalı kaynak projede kullanmak | Telif bildirimini ve lisans metnini korumak | Yazılım "olduğu gibi" sunulur; doğacak zararlardan yazar sorumlu değildir |

Bağımlılık lisansları (hepsi MIT uyumlu): mihomo çekirdeği MIT, `cryptography`
Apache-2.0/BSD, `PyYAML` MIT.

### Telif hakkı ne zaman doğar?

Türkiye'de 5846 sayılı **FSEK** uyarınca bilgisayar programları "ilim ve edebiyat
eseri" sayılır ve koruma **eserin meydana getirildiği anda kendiliğinden** doğar —
herhangi bir başvuru veya tescil şartı yoktur. Depodaki `LICENSE` dosyası ve git
commit geçmişi bu sahipliğin ilk kanıtıdır.

### İspat gücünü artırmak istersen (isteğe bağlı)

Tescil **hak kurucu değil, hak belirticidir**; sadece bir uyuşmazlıkta ispatı
kolaylaştırır. Üç yol, ucuzdan pahalıya:

1. **Git geçmişi (ücretsiz, zaten var):** commit'ler tarih/saat damgalıdır ve
   sonradan değiştirilemez. Ek bir işlem gerekmez.
2. **Zaman damgası / noter e-tespit (düşük maliyet):** 5070 sayılı Kanun
   kapsamında kod arşivinin hash'ini zaman damgalatmak veya noterden e-tespit
   yaptırmak. Türkiye Noterler Birliği'nin e-tespit sistemi üzerinden yapılır.
3. **Kültür ve Turizm Bakanlığı — isteğe bağlı kayıt-tescil (ücretli):**
   Telif Hakları Genel Müdürlüğü'ne e-Devlet üzerinden başvurulur; kaynak kodun
   ilk/son 25 sayfası, taahhütname ve teknik dokümantasyon istenir. Belge
   zaman damgasıyla üretilir ve uyuşmazlıkta güçlü delil sayılır.

> Not: Bu bölüm hukuki danışmanlık değildir; ticari bir ürüne dönüştürmeyi
> düşünüyorsan bir avukatla görüşmen en doğrusu.
