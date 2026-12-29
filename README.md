![Bozkurt](assets/banner.png)

# Bozkurt Güvenlik Duvarı

4000 kullanıcılı bir işletme ya da kamu kurumu için Debian 13 tabanlı güvenlik duvarı. Tek komutla kurulur; web panelinden ya da Cisco alışkanlığına yakın bir komut satırından yönetilir.

| Açılış menüsü (GRUB) | Açılış ekranı |
|---|---|
| ![GRUB](docs/gorsel/grub.png) | ![Açılış](docs/gorsel/acilis.png) |

**[Kullanım kılavuzu](docs/KILAVUZ.md)**: kurulum, yönetim, sorun giderme ve bütün dosyaların açıklaması.

## Kurulum

Gerekenler: temiz kurulmuş Debian 13 (masaüstüsüz), en az 2 ağ kartı (3 önerilir), kurulum sırasında internet.

```bash
sudo apt install -y git
git clone https://github.com/selcukdikici1625-svg/bozkurt-firewall.git
cd bozkurt-firewall
sudo ./setup.sh
sudo reboot
```

`setup.sh` ağ kartlarını sorar. Sormadan kurmak için:

```bash
sudo ./setup.sh --wan eno1 --lan eno2 --mgmt eno3 --wan-adres 203.0.113.2/29 --wan-gecit 203.0.113.1 --evet
```

Yeniden başladıktan sonra bilgisayarınızı yönetim ağına bağlayın. Adresinizi otomatik alırsınız.

| | |
|---|---|
| Web paneli | `https://10.99.0.1:9090` |
| Komut satırı | `ssh admin@10.99.0.1` |
| İlk kullanıcı | `admin` |
| İlk şifre | `Bu+374584` |

> **İlk şifre bu sayfada herkese açıktır.** Bu yüzden ilk girişte değiştirilmesi zorunludur (en az 12 karakter). Cihazı, şifreyi değiştirmeden canlı ağa bağlamayın. SSH ve panel internet tarafına hiçbir ayarla açılamaz.

## Ağ yerleşimi

![Topoloji](assets/topoloji.png)

Adresler ve VLAN'lar örnektir; panelde **Ayarlar** bölümünden değiştirilir.

## Yönetim

![Panel](docs/gorsel/panel.png)

*Görüntüdeki veriler örnektir.*

```text
bozkurt# show access-list
bozkurt# packet-tracer misafir tcp 10.30.0.50 10.50.0.10 443
bozkurt# configure terminal
bozkurt(config)# object network web 10.50.0.10
bozkurt(config)# nat web https to 10.50.0.10
bozkurt(config)# rule 200 permit from personel to dis service ssh name "Destek ekibi" log
bozkurt(config)# block domain ornek.com
bozkurt(config)# show diff
bozkurt(config)# commit confirm 5
bozkurt(config)# confirm
```

`commit confirm 5`: 5 dakika içinde `confirm` yazmazsanız eski ayar kendiliğinden döner. Uzaktan yanlış bir kural yazıp dışarıda kalmazsınız. Bütün komutlar: `help`. VPN, OSPF/BGP, yedeklilik gibi ayarlar: `edit` ya da panel. Örnekler: [docs/AYARLAR.md](docs/AYARLAR.md)

## Kullanıcılar, raporlar ve uyarılar

| Kural düzenleme ve analiz | Kullanıcı raporu | Yasak siteye girene çıkan uyarı |
|---|---|---|
| ![Kurallar](docs/gorsel/kurallar.png) | ![Rapor](docs/gorsel/raporlar.png) | ![Uyarı](docs/gorsel/uyari.png) |

- **Kurallar:** panelden düzenleme, 24 hazır örnek, çalışmayan ve riskli kuralları bulan analiz
- **Ağ:** internet hattı ve VLAN ekleme, hat kesilince yedeğe geçiş
- **Etki alanı:** Active Directory/LDAP ile kullanıcı ve grup bazlı kural
- **Raporlar:** kullanıcı bazında girilen siteler ve ihlaller
- **Uyarılar:** kullanıcıya yanıp sönen ünlemli sayfa; yöneticiye panel, e-posta ve SMS

Kurulumu ve sınırları: [docs/KULLANICILAR.md](docs/KULLANICILAR.md)

## Cisco özelliklerinin karşılığı

Cisco'nun yazılımı kapalıdır ve kopyalanamaz. Aşağıdakiler aynı işi gören açık kaynak karşılıklarıdır. Komutlar benzer ama IOS/ASA ile birebir uyumlu değildir.

| Cisco | Bozkurt | Durum |
|---|---|---|
| Durum denetimli ACL, bölgeler, nesne grupları, zaman aralığı | nftables | Var |
| Statik NAT, PAT, NAT havuzu, port yönlendirme | nftables | Var |
| packet-tracer, hit count, capture | `packet-tracer`, `show access-list`, `capture` | Var |
| Firepower/Snort IPS | Suricata, Emerging Threats imzaları | Var |
| Talos tehdit istihbaratı | USOM, Spamhaus, Emerging Threats listeleri | Var, kapsamı daha dar |
| URL süzme | DNS ve TLS alan adına göre engelleme | Kısmi: kategori veritabanı yok |
| AVC uygulama denetimi | Suricata protokol tanıma | Kısmi: binlerce hazır uygulama yok |
| Siteler arası IKEv2 / VTI | strongSwan | Var |
| AnyConnect uzak erişim | ocserv (Cisco Secure Client ve OpenConnect bağlanır) | Var |
| Kullanıcı ve grup bazlı kural (Identity Firewall) | Active Directory/LDAP, giriş sayfası, Windows oturum bildirimi | Var |
| İkinci hatta geçiş (IP SLA) | Hat yoklama ve öncelik | Var; yük paylaşımı ve PPPoE yok |
| OSPF, BGP, statik yönlendirme | FRRouting | Var |
| Active/Standby failover | keepalived + conntrackd | Var; ayar eşlemesi elle yapılır |
| QoS | CAKE | Var |
| VLAN, LACP, DHCP sunucu | systemd-networkd, Kea | Var |
| SYN seli, bağlantı sınırı, uRPF | nftables | Var |
| Zaman damgalı kayıt | SHA-256 zinciri + RFC 3161 | Var |
| NetFlow, Syslog, SNMPv3 | softflowd, rsyslog, snmpd | Var |
| TLS şifre çözme, AMP/sandbox | | **Yok** |
| ISE / TrustSec, 802.1X | | **Yok** |
| ASA cluster, multi-context, FMC, SD-WAN | | **Yok** |
| IPv6 yönlendirme | | **Yok** (IPv6 geçişi kapalıdır) |

## Donanım

Ölçüme değil tahmine dayanır; satın almadan önce kendi trafiğinizle deneyin.

| İnternet hızı | İşlemci | Bellek | Ağ kartı |
|---|---|---|---|
| 1 Gbit/s | 8 çekirdek | 32 GB | 4 × 1/2,5 GbE (Intel) |
| 5 Gbit/s | 16 çekirdek | 64 GB | 2 × 10 GbE + 2 × 1 GbE |
| 10 Gbit/s | 32 çekirdek | 128 GB | 2 × 25 GbE + 2 × 1 GbE |

Kesintisiz çalışma için iki eş makine kurun. Bağlantı tablosu 16 GB ve üzeri bellekte 2 milyon oturuma ayarlanır.

## Neler denendi?

**Debian üzerinde henüz denenmedi.** Geliştirme ortamı Debian depolarına erişemediği için deneme, aynı paketlerin Ubuntu 24.04 sürümleriyle sanal makinede yapıldı. Canlıya almadan önce boş bir Debian 13 makinede deneyin.

Sanal makinede çalıştığı görülenler:

- Diskten açılış, GRUB ve açılış ekranında bozkurt görseli (yukarıdaki iki görüntü oradan)
- Kuralların ağ açılmadan önce yüklenmesi
- `admin` ile ilk giriş ve zorunlu şifre değişimi
- VLAN üzerinden DHCP, yasak alan adının DNS'te engellenmesi
- Trafiğin Suricata'dan geçmesi, yasak alan adına TLS bağlantısının düşürülmesi
- Onaylanmayan değişikliğin kendiliğinden geri alınması
- 25 gerçek trafik denemesi: `sudo python3 tests/ag_testi.py`

- Kayıtların mühürlenmesi, zaman damgası alma, doğrulama ve kayıt paketi (yerel sınama sunucusuyla)

- Giriş sayfası, grup kuralı, uyarı sayfası, ihlal kaydı, hat yedekleme: `sudo python3 tests/kullanici_testi.py`
- Active Directory girişi ve iç içe gruplar (Samba AD ile)

Yalnız ayar dosyası denetlenen, uçtan uca denenmeyenler: gerçek Kamu SM sunucusu, Microsoft Active Directory, Windows betikleri (yalnız sözdizimi denetlendi), gerçek NetGSM hesabı, karşı uçla IPsec ve AnyConnect bağlantısı, OSPF/BGP komşuluğu, iki makineli yedeklilik, NetFlow, listelerin internetten inmesi, web panelinin Cockpit içinde kullanımı, 4000 kullanıcılık yük.

## Kamu kurumları için

- **5651:** NAT oturumları adres ve saatle yazılır, 730 gün saklanır, her gece SHA-256 zinciriyle mühürlenir. DHCP, VPN ve yönetici kayıtları da mühürlenir. [Zaman damgası](docs/KILAVUZ.md#8-zaman-damgası) Kamu SM ya da RFC 3161 destekleyen başka bir sağlayıcıdan alınır; hesap gerektiği için kapalı gelir. Yasal yeterliliği kurumunuzun hukuk ve bilgi işlem birimi değerlendirmelidir.
- **KVKK:** Site istatistiği kapalı gelir. Açmadan önce çalışanları yazılı olarak bilgilendirin. Yalnız site adı tutulur, sayfa adresi ve içerik tutulmaz.
- **Belge:** Bu yazılımın Common Criteria, TSE ya da benzeri bir güvenlik belgesi yoktur. Şartname isteyebilir; önceden bakın.
- **Destek:** Üretici desteği yoktur. Canlıya almadan önce bağımsız sızma testi yaptırın.

## Dosyalar

| Yol | İçerik |
|---|---|
| [setup.sh](setup.sh) | Kurulum |
| [docs/KILAVUZ.md](docs/KILAVUZ.md) | Kullanım kılavuzu |
| [docs/KULLANICILAR.md](docs/KULLANICILAR.md) | Etki alanı, raporlar, uyarılar |
| [istemci](istemci) | Windows betikleri |
| [config/varsayilan.yaml](config/varsayilan.yaml) | İlk ayarlar ve kurallar |
| [src/bozkurt](src/bozkurt) | Denetim, üretim, komut satırı |
| [sistem](sistem) | Açılış teması, panel, servisler |
| [assets](assets) | Görseller (`python3 assets/uret.py` ile üretilir) |
| [tests](tests) | Testler |

Cisco, IOS, ASA, AnyConnect ve Firepower, Cisco Systems'in markalarıdır. Bu projenin Cisco ile ilişkisi yoktur.

## Makale (ön baskı)

Selçuk Dikici, *Bozkurt: An Integrated Open-Source Firewall with Transactional Configuration and Verifiable Logs*, 30 Aralık 2026: [PDF, İngilizce](docs/preprint-firewall.pdf) · DOI: [10.5281/zenodo.25772421](https://doi.org/10.5281/zenodo.25772421)

Hakem değerlendirmesinden geçmemiştir. Claude (Anthropic) desteğiyle hazırlanmıştır.
