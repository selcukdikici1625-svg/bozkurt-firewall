![Bozkurt](../assets/banner.png)

# Bozkurt Güvenlik Duvarı: Kullanım Kılavuzu

Sürüm 1.2.0

1. [Nasıl çalışır?](#1-nasıl-çalışır)
2. [Hazırlık](#2-hazırlık)
3. [Kurulum](#3-kurulum)
4. [İlk giriş ve ilk gün](#4-ilk-giriş-ve-ilk-gün)
5. [Web paneli](#5-web-paneli)
6. [Komut satırı](#6-komut-satırı)
7. [Sık yapılan işler](#7-sık-yapılan-işler)
8. [Zaman damgası](#8-zaman-damgası)
9. [Hazır gelen kurallar](#9-hazır-gelen-kurallar)
10. [Bakım ve yedekleme](#10-bakım-ve-yedekleme)
11. [Sorun giderme](#11-sorun-giderme)
12. [Bütün dosyalar](#12-bütün-dosyalar)

> Yazılım Ubuntu 24.04 tabanlı bir sanal makinede denendi, gerçek Debian 13 üzerinde henüz denenmedi. İlk kurulumu boş bir test makinesinde yapın. Denenen ve denenmeyen özellikler [README](../README.md#neler-denendi) içindedir.

## 1. Nasıl çalışır?

Ağ **bölgelere** ayrılır: `dis` (internet), `yonetim`, `sunucu`, `personel`, `telefon`, `misafir`, `vpn`. Bölgeler arasında geçiş kapalıdır; yalnız yazdığınız kurallar izin verir. Aynı bölgedeki iki VLAN da birbirini görmez.

![Topoloji](../assets/topoloji.png)

Bir bağlantı şu sırayla işlenir:

1. Bozuk paketler, sahte kaynak adresleri ve tehdit listesindeki adresler düşürülür.
2. Port yönlendirme varsa hedef adres çevrilir.
3. Kurallar numara sırasıyla okunur, ilk uyan uygulanır. Hiçbiri uymazsa bağlantı reddedilir.
4. İzin verilen trafik saldırı denetiminden (Suricata) geçer.
5. İnternete çıkarken adres dış adrese çevrilir.

Bütün ayarlar tek dosyadadır: `/etc/bozkurt/calisan.yaml`. Değişiklik önce **aday** olarak saklanır, denetlenir ve ancak `commit` ile uygulanır. nftables, Suricata gibi programların dosyalarını elle değiştirmeyin; bir sonraki `commit` üzerine yazar.

## 2. Hazırlık

- Temiz kurulmuş Debian 13. Kurulumda yalnız **SSH server** ve **standard system utilities** seçin, masaüstü seçmeyin.
- En az 2, tercihen 3 ağ kartı: internet, iç ağ, yönetim.
- Kurulum sürerken çalışan internet.
- Makinenin başında olmak ya da uzak konsol (iLO, iDRAC). Yeniden başlatınca eski ağ ayarları ve SSH bağlantınız gider.

**İç ağ anahtarı (switch).** Duvarın iç ağ kartının bağlandığı port trunk olmalıdır. Cisco anahtar için örnek:

```text
vlan 11,12,13,14,20,30,50
interface GigabitEthernet1/0/1
 description Bozkurt
 switchport mode trunk
 switchport trunk allowed vlan 11-14,20,30,50
```

Ayrı yönetim kartı yoksa yönetim ağı aynı kabloda **etiketsiz** gelir. O durumda anahtarda ayrı bir native VLAN ayırın ve onu da trunk'ın izinli listesine ekleyin; bu VLAN'a yalnız yöneticilerin bilgisayarlarını bağlayın.

**Hazır adresler:**

| Ağ | VLAN | Duvarın adresi | Dağıtılan adresler |
|---|---|---|---|
| Yönetim | ayrı kart ya da etiketsiz | 10.99.0.1/24 | 10.99.0.100-200 |
| Personel 1 | 11 | 10.10.0.1/22 | 10.10.0.20-10.10.3.250 |
| Personel 2 | 12 | 10.10.4.1/22 | 10.10.4.20-10.10.7.250 |
| Personel 3 | 13 | 10.10.8.1/22 | 10.10.8.20-10.10.11.250 |
| Personel 4 | 14 | 10.10.12.1/22 | 10.10.12.20-10.10.15.250 |
| Telefon | 20 | 10.20.0.1/20 | 10.20.0.20-10.20.15.250 |
| Misafir | 30 | 10.30.0.1/21 | 10.30.0.20-10.30.7.250 |
| Sunucu | 50 | 10.50.0.1/24 | dağıtılmaz, elle verilir |

## 3. Kurulum

```bash
sudo apt install -y git
git clone https://github.com/selcukdikici1625-svg/bozkurt-firewall.git
cd bozkurt-firewall
sudo ./setup.sh
sudo reboot
```

Hangi ağ kartının hangisi olduğunu görmek için: `ip -br link`. Takılı kabloyu çekip komutu yinelerseniz durumu değişen kart odur.

| Seçenek | Anlamı |
|---|---|
| `--wan eno1` | İnternet kartı |
| `--lan eno2` | İç ağ kartı |
| `--mgmt eno3` | Ayrı yönetim kartı (isteğe bağlı) |
| `--wan-adres 203.0.113.2/29` | Sabit dış adres. Yazılmazsa DHCP kullanılır |
| `--wan-gecit 203.0.113.1` | Dış ağ geçidi; sabit adresle birlikte zorunlu |
| `--ad merkez-fw` | Makine adı |
| `--ips-kapali` | Suricata'yı kurar ama açmaz |
| `--evet` | Soru sormaz; `--wan` ve `--lan` verilmiş olmalı |
| `--zorla` | Debian dışında da dener, desteklenmez |

Kurulum kaydı `/var/log/bozkurt-kurulum.log` dosyasındadır. Yarıda kalırsa nedeni giderip `setup.sh` dosyasını yeniden çalıştırabilirsiniz.

## 4. İlk giriş ve ilk gün

Bilgisayarınızı yönetim ağına bağlayın, adres otomatik gelir. Sonra:

- Panel: `https://10.99.0.1:9090`. Sertifika kendinden imzalı olduğu için tarayıcı uyarı verir.
- Komut satırı: `ssh admin@10.99.0.1`

Kullanıcı `admin`, ilk şifre `Bu+374584`. **Bu şifre internette herkese açıktır**, bu yüzden ilk girişte yenisi istenir: en az 12 karakter; büyük harf, küçük harf, rakam ve işaretten en az üçü. SSH'de şifre değişince bağlantı kapanır, yeni şifreyle tekrar girin.

İlk gün yapılacaklar:

1. `show interfaces`: kartlar `up` mı?
2. `show services`: `IPS`, `DNS`, `DHCP` `active` mi?
3. Personel VLAN'ından bir bilgisayarla internete çıkın.
4. `packet-tracer misafir tcp 10.30.0.50 10.50.0.10 443` sonucu `DENY` olmalı.
5. Adresleri, VLAN'ları ve kuralları kurumunuza göre düzenleyin.
6. Ayarı yedekleyin ([bölüm 10](#10-bakım-ve-yedekleme)).

## 5. Web paneli

![Panel](gorsel/panel.png)

*Görüntüdeki veriler örnektir.*

Soldaki menüden **Bozkurt** sayfasını açın. "Durum okunamadı" yazarsa üstteki **Yönetici erişimi** düğmesine basıp şifrenizi girin.

| Sekme | İçerik |
|---|---|
| Özet | Bağlantı, işlemci, bellek, kartlar, servisler, zaman damgası, koruma sayaçları |
| Kurallar | Kural ekleme, düzenleme, sıralama, kapatma, silme; hazır örnekler; analiz; kural sınama; port yönlendirme |
| Ağ | İnternet hatları (WAN), iç ağlar ve VLAN, DHCP, bölgeler ve NAT |
| Kullanıcılar | Açık oturumlar, giriş ayarı, etki alanı, yerel kullanıcılar, yasak siteler, uyarı metni |
| Raporlar | Kullanıcı ve site istatistikleri, ihlaller |
| Bildirimler | Uyarı listesi, e-posta, SMS, hangi olayın nereye gideceği |
| IPS | Son saldırı alarmları |
| Metin | Bütün yapılandırma, metin olarak |

Yaptığınız değişiklik hemen etkin olmaz; önce denetlenip saklanır. Üstte çıkan **Uygula (5 dk onaylı)** düğmesine basın, her şey yolundaysa **Onayla** deyin. Onaylamazsanız 5 dakika sonra eski ayar döner. Kritik bir olayda panelin üstünde yanıp sönen ünlemli kırmızı şerit çıkar.

### Kural analizi

Kurallar sekmesi, uygulanmamış değişiklikler dahil bütün kuralları kendiliğinden inceler:

| Bulgu | Anlamı |
|---|---|
| Hiç çalışmaz | Üstteki bir kural aynı trafiğe önce ve ters karar veriyor |
| Gereksiz kural | Üstteki kural aynı işi zaten yapıyor |
| Kısmi çakışma | Üstteki kural trafiğin bir bölümüne ters karar veriyor |
| İnternetten içeri açık, çok geniş izin, riskli servis | Güvenlik açığı doğurabilir |
| NAT eksik, boş bölge | Kural var ama trafik geçemez |
| Kullanılmıyor | 7 günden uzun süredir hiçbir bağlantı uymadı |

Analiz kuralları ikişer ikişer karşılaştırır; birkaç kuralın birlikte örttüğü bir kuralı bulamaz. **Örnekten ekle** 24 hazır kural sunar (mesai saati, grup izni, Tor ve kişisel VPN engeli, etki alanı portları gibi). Adresleri ve grup adlarını kurumunuza göre değiştirin.

### İnternet hatları ve VLAN

**Ağ** sekmesinde hat ya da VLAN ekleyin. Birden çok hat varsa önceliği küçük olan kullanılır. Duvar her hattı 10 saniyede bir yoklar; üç denemede yanıt gelmezse trafiği sıradaki hatta geçirir, düzelince geri alır ve iki durumda da bildirir. İki hat aynı anda yük paylaşmaz. PPPoE desteklenmez; modem bağlantıyı kendisi kurmalıdır.

### Kullanıcılar, raporlar ve uyarılar

Etki alanı, kullanıcı/grup kuralları, site istatistikleri, uyarı sayfası, e-posta ve SMS: [KULLANICILAR.md](KULLANICILAR.md)

## 6. Komut satırı

SSH ile girince `bozkurt#` satırı gelir. Linux kabuğuna geçmek için `exit` yazın, dönmek için `sudo bozkurt`.

### Ana kip

| Komut | İşi |
|---|---|
| `show <konu>` | Bilgi gösterir |
| `packet-tracer <bölge> <tcp\|udp\|icmp> <kaynak> <hedef> [port] [user <ad>]` | Bağlantının hangi kurala takılacağını söyler, paket göndermez |
| `capture <arayüz> [host <ip>] [port <n>]` | 100 paket yakalar |
| `ping`, `traceroute <hedef>` | Bağlantı denemesi |
| `clear conn <ip>` | Bir adresin açık oturumlarını keser |
| `vpn-user add\|delete <ad>` | Uzak erişim kullanıcısı |
| `user add\|password\|delete\|logout\|test` | Yerel kullanıcı, oturum kapatma, etki alanı sınaması |
| `secret smtp\|sms\|ldap\|agent\|timestamp` | Bağlantı parolalarını kaydeder |
| `alert-test email\|sms` | Sınama iletisi gönderir |
| `timestamp ...` | Zaman damgası, [bölüm 8](#8-zaman-damgası) |
| `update feeds\|ips` | Tehdit listelerini ya da saldırı imzalarını yeniler |
| `commit confirm <dakika>` | Adayı süreli uygular |
| `confirm` | Süreli değişikliği kalıcı yapar |
| `commit` ya da `write memory` | Hemen kalıcı uygular |
| `rollback` | Önceki ayara döner (son 50 ayar saklanır) |
| `discard` | Uygulanmamış değişikliği atar |
| `configure terminal` | Ayar kipine girer |
| `reload` | Makineyi yeniden başlatır |

`show` konuları: `version`, `running-config`, `candidate-config`, `diff`, `interfaces`, `zones`, `access-list`, `nat`, `conn [ip]`, `route`, `ospf`, `bgp`, `vpn`, `failover`, `ips`, `threat-detection`, `dhcp`, `arp`, `services`, `logging`, `timestamp`, `history`, `analysis`, `users`, `user <ad>`, `top-sites`, `violations`, `alerts`, `wan`.

### Ayar kipi

| Komut | İşi |
|---|---|
| `rule <no> permit\|deny\|reject from <bölge> to <bölge> [source X] [destination Y] [service Z] [user A,B] [group "G"] [name "..."] [log] [alert]` | Kural ekler; numara varsa eskisinin yerine geçer |
| `rule-template list` / `add <id>` | Hazır kural örnekleri |
| `rule-renumber` | Kuralları sırayı bozmadan 10'ar numaralar |
| `object network\|service <ad> <değer...>` | Ad verilmiş adres ya da servis |
| `nat <ad> <servis> to <iç-ip> [port]` | Port yönlendirme |
| `ip route <ağ/maske> <geçit>` | Statik yönlendirme |
| `block domain <alan>` | Siteyi engeller |
| `hostname <ad>` | Makine adı |
| `no ...` | Siler: `no rule 200`, `no nat web`, `no block domain ornek.com` |
| `edit` | Bütün ayarları nano ile açar |
| `do <komut>` | Ana kip komutunu çalıştırır |

`deny` bağlantıyı sessizce düşürür, `reject` karşı tarafa ret bildirir. Birden çok değer virgülle, **boşluksuz** yazılır: `from personel,misafir`.

Hazır servis adları: `web http https quic dns dot ntp ssh telnet rdp smb ldap kerberos smtp submission imap pop3 ftp sip rtp mssql mysql postgres snmp syslog radius ping`. Diğerleri için `tcp/8443` ya da `udp/5000-6000` yazın.

## 7. Sık yapılan işler

Her örnek ayar kipinde başlar (`configure terminal`) ve şöyle biter:

```text
show diff
commit confirm 5
confirm
```

**Personele yeni bir servis açmak**

```text
rule 200 permit from personel to dis service tcp/8443 name "Banka uygulamasi"
```

**İçerideki web sunucusunu yayımlamak.** İzin kuralı kendiliğinden eklenir.

```text
nat web https to 10.50.0.10
```

**Siteyi engellemek.** Alt alan adları da kapanır.

```text
block domain ornek.com
```

**Tek bir bilgisayarın internetini kesmek.** Numara, izin kurallarından (100 ve sonrası) küçük olmalı.

```text
rule 60 deny from personel to dis source 10.10.1.25 log
```

Açık oturumları hemen kesmek için uyguladıktan sonra `do clear conn 10.10.1.25`.

**Başka bir yönlendirici arkasındaki ağ**

```text
ip route 10.70.0.0/16 10.50.0.254
```

**Yeni VLAN.** Panelde **Ağ > VLAN ekle**; ya da `edit` ile `interfaces` listesine ekleyin, anahtarda da VLAN'ı açın:

```yaml
  - {name: personel5, parent: lan, vlan: 15, zone: personel, address: 10.10.16.1/22, dhcp: {range: 10.10.16.20-10.10.19.250}}
```

**Aygıta hep aynı adresi vermek.** İlgili arayüzün `dhcp` bölümüne:

```yaml
dhcp: {range: 10.10.0.20-10.10.3.250, reservations: [{mac: "aa:bb:cc:dd:ee:ff", ip: 10.10.0.15}]}
```

**SNMPv3 ile izleme.** Linux kabuğunda bir kullanıcı oluşturun; komut şifreyi sorar. İzleme sunucusu yönetim ağında olmalıdır.

```bash
sudo systemctl stop snmpd
sudo net-snmp-create-v3-user -ro -a SHA-256 -x AES izleme
sudo systemctl start snmpd
```

IPsec, uzak kullanıcı VPN'i, Active Directory, iki duvarlı yedeklilik ve saatli kurallar: [AYARLAR.md](AYARLAR.md)

## 8. Zaman damgası

Her gece döndürülen kayıtların özetleri bir zincire eklenir. Damga bu zincire alınır; tek damga o güne kadarki bütün kayıtları kapsar. Sunucuya kayıtlarınız değil, yalnız 32 baytlık bir özet gider. Kurulumda kapalı gelir, çünkü bir sağlayıcı hesabı gerekir.

### Kamu SM ile açma

1. Kamu SM'den zaman damgası hizmeti alın. Müşteri numarası ve parola verilir.
2. Ayarlar bölümünde `logging` satırını düzenleyip uygulayın:

   ```yaml
   logging: {retention_days: 730, timestamp: {enabled: true, provider: kamusm, username: 12345}}
   ```

3. Parolayı komut satırında girin. Ayar dosyasına ve yedeklere yazılmaz:

   ```text
   timestamp password
   ```

4. Sağlayıcının kök sertifikasını (PEM, varsa alt kökle aynı dosyada) kendi sitesinden indirip `/etc/bozkurt/damga-kok.pem` olarak kaydedin. Bu dosya yoksa damga alınır, ama **kimin verdiği denetlenemez**.
5. `timestamp credit` ile bağlantıyı, ertesi gün `show timestamp` ile ilk damgayı denetleyin.

Günde bir damga alınır, yılda yaklaşık 365 kontör gider. Kontör 30'un altına inince sistem kaydına uyarı düşer.

> Kamu SM'ye özgü kimlik bölümü, resmî belgeden değil açık kaynak istemcilerden öğrenilerek yazıldı ve gerçek Kamu SM sunucusunda **henüz denenmedi**. Varsayılan adres şifresiz `http` kullanır; parola açık gitmez ama uzun ve başka yerde kullanılmayan bir parola seçin.

### Başka bir sağlayıcı

RFC 3161 destekleyen her sunucu kullanılabilir. Adresi ve giriş yöntemini sağlayıcınızdan alın:

```yaml
# Kimliksiz
timestamp: {enabled: true, provider: rfc3161, url: "http://damga.example/tsr"}
# Kullanıcı adı ve parola (yalnız https)
timestamp: {enabled: true, provider: rfc3161, url: "https://damga.example/tsr", auth: basic, username: kurum}
# İstemci sertifikası: sertifika ve anahtar /etc/bozkurt/damga-istemci.pem içinde
timestamp: {enabled: true, provider: rfc3161, url: "https://damga.example/tsr", auth: cert}
```

Yurt dışındaki ücretsiz sunucular denemek için uygundur. Resmî kullanımda hangi sağlayıcının geçerli olduğunu hukuk biriminize sorun.

### Komutlar

| Komut | İşi |
|---|---|
| `show timestamp` | Son damga, bekleyen kayıt, son hata |
| `timestamp now` | Bekleyen kayıt varsa hemen damga alır |
| `timestamp verify` | Bütün kayıtları, zinciri ve damgaları denetler |
| `timestamp credit` | Kamu SM kontörünü sorar |
| `timestamp password` | Parolayı kaydeder |
| `timestamp export 20270101 20270115` | O günlerin kayıtlarını, zinciri ve damgayı ev dizininize paketler (resmî talep için) |

Panelde **Özet** sekmesinde de durum, **Şimdi damgala** ve **Doğrula** düğmeleri vardır.

Sunucuya ulaşılamazsa saatte bir yeniden denenir. Sunucu yanıt verir ama damga geçersizse, boşuna kontör harcanmasın diye otomatik deneme durur; nedeni `show timestamp` gösterir, düzeltince `timestamp now` yazın. Geçersiz yanıt `/var/log/bozkurt/damga-gecersiz.tsr` olarak saklanır.

**Mühürlenen kayıtlar:** NAT oturumları, DHCP (hangi adres hangi cihazdaydı), VPN, yönetici girişleri ve reddedilen trafik. Günün kaydı gece mühürlendiği için o gün henüz korunmaz.

## 9. Hazır gelen kurallar

| No | Kimden | Nereye | Ne | İşlem |
|---|---|---|---|---|
| 10 | yonetim | her yer | hepsi | izin |
| 20 | misafir | iç ağlar | hepsi | engelle, kaydet |
| 30 | personel, misafir | dis | QUIC | reddet; tarayıcı TLS'e döner, IPS alan adını görebilir |
| 40 | personel, misafir, telefon | dis | DNS | reddet; duvarın DNS'i kullanılsın |
| 50 | personel, misafir | dis | SMTP (25) | engelle, kaydet; virüslü makine spam atmasın |
| 100 | personel, vpn | sunucu | web, dns, ldap, kerberos, smb, ping | izin |
| 110 | personel | dis | web, e-posta, ping | izin |
| 120 | misafir | dis | web | izin |
| 130 | telefon | sunucu, dis | SIP, RTP | izin |
| 140 | sunucu | dis | web, ntp, smtp | izin |

## 10. Bakım ve yedekleme

Kendiliğinden yapılanlar: tehdit listeleri 4 saatte bir, saldırı imzaları her gece 03:30 sonrasında, kayıt mührü ve zaman damgası her gece 01:00'de, Debian güvenlik güncellemeleri günlük. Çekirdek güncellemesi için makineyi siz yeniden başlatırsınız.

**Yedek alma** (Linux kabuğunda). Dosyada VPN şifreleri bulunur, güvenli yerde saklayın.

```bash
sudo install -m 600 -o admin /etc/bozkurt/calisan.yaml ~/bozkurt-yedek.yaml
```

**Yedekten dönme**

```bash
sudo bozkurt candidate-set < ~/bozkurt-yedek.yaml
sudo bozkurt commit confirm 5
sudo bozkurt confirm
```

VPN kullanıcıları ve sertifikası bu dosyada değildir; `/etc/ocserv` klasörünü ve `/etc/bozkurt` klasörünün tamamını da yedekleyin.

**Bozkurt'u güncelleme.** Ayarlarınız ve şifreniz korunur; kart sorularına aynı yanıtları verin.

```bash
cd bozkurt-firewall && git pull && sudo ./setup.sh && sudo reboot
```

**Kayıtlar**

| Dosya | İçerik |
|---|---|
| `/var/log/bozkurt/oturum.log` | NAT oturumları (5651 için temel kayıt) |
| `/var/log/bozkurt/duvar.log` | Reddedilen ve `log` işaretli bağlantılar |
| `/var/log/bozkurt/dhcp.log` | Hangi adres hangi cihaza verildi |
| `/var/log/bozkurt/vpn.log` | VPN bağlantıları |
| `/var/log/bozkurt/dns.log` | Engellenen alan adı sorguları |
| `/var/log/bozkurt/yonetim.log` | Yönetici girişleri ve ayar değişiklikleri |
| `/var/log/bozkurt/muhur-<tarih>.zincir`, `.tsr` | Damgalanan zincir ve zaman damgası |
| `/var/log/bozkurt/muhur.zincir` | Kayıtların SHA-256 zinciri |
| `/var/log/suricata/eve.json` | Saldırı denetimi olayları |

Mührü denetleme: `sudo /usr/local/lib/bozkurt/muhurle.sh --dogrula`

## 11. Sorun giderme

| Belirti | Ne yapmalı? |
|---|---|
| Kurulum durdu | `sudo tail -40 /var/log/bozkurt-kurulum.log` |
| Panel ya da SSH açılmıyor | Yönetim ağında mısınız? Adresiniz 10.99.0.x mi? Diğer ağlardan bilerek kapalıdır |
| VLAN'daki bilgisayar adres almıyor | Anahtar portu trunk mı, VLAN izinli mi? `show services`, `show dhcp`, `capture personel1 port 67` |
| Adres var, internet yok | `show interfaces`, `show route` (default satırı var mı?), `ping 9.9.9.9` |
| Tek bir site ya da program çalışmıyor | `packet-tracer` ile kuralı, `show ips` ile alarmı, `show logging` ile reddi bulun |
| Güvenilir bir site DNS'te engelli | Ayarlarda `dns_filter: allowed: [site.com]`, sonra `update feeds` |
| Yanlış ayar uygulandı | `rollback` |
| `commit` hata veriyor | Hiçbir şey değişmemiştir; iletide hangi programın neyi reddettiği yazar |
| "Onay bekleyen bir değişiklik var" | `confirm` ya da `rollback` |
| Zaman damgası alınmıyor | `show timestamp` son hatayı gösterir. "could not be authenticated": müşteri no ya da parola yanlış |
| Kullanıcı kuralı çalışmıyor | `show users` listesinde mi? Grubu doğru mu: `user test <ad>` |
| Yasak sitede uyarı yerine sertifika hatası çıkıyor | Uyarı sertifikası bilgisayara dağıtılmamış: [KULLANICILAR.md](KULLANICILAR.md#uyarı-sayfası) |
| E-posta ya da SMS gelmiyor | `alert-test email`, `show alerts` |
| Bir servis `failed` | Linux kabuğunda `sudo systemctl status <servis>` ve `sudo journalctl -u <servis> -n 50` |

**admin şifresi unutuldu.** Makinenin başında, GRUB menüsünde `e` tuşuna basın, `linux` ile başlayan satırın sonuna `init=/bin/bash` ekleyip Ctrl+X ile açın. Sonra:

```bash
mount -o remount,rw /
passwd admin
sync
reboot -f
```

Makineye elle erişebilen herkes bunu yapabilir; duvarı kilitli kabinde tutun.

**Kurallar yüklenemezse** duvar acil kipe geçer: bütün geçiş kapanır, yalnız yönetim ağından SSH ve panel çalışır.

## 12. Bütün dosyalar

### Depodaki dosyalar

| Dosya | İşi |
|---|---|
| [README.md](../README.md) | Tanıtım, Cisco karşılaştırması, denenenler |
| [setup.sh](../setup.sh) | Kurulum |
| [.gitignore](../.gitignore) | Git'e girmeyecek geçici dosyalar |
| **config** | |
| [varsayilan.yaml](../config/varsayilan.yaml) | İlk ağlar, bölgeler ve kurallar |
| [ornek-kurallar.yaml](../config/ornek-kurallar.yaml) | 24 hazır kural örneği |
| **istemci** (Windows) | |
| [etki-alani-oturum-bildir.ps1](../istemci/etki-alani-oturum-bildir.ps1) | Windows oturumlarını duvara bildirir (etki alanı denetleyicisinde) |
| [uyari-penceresi.ps1](../istemci/uyari-penceresi.ps1) | Kullanıcının ekranına uyarı penceresi açar |
| **docs** | |
| [KILAVUZ.md](KILAVUZ.md) | Bu kılavuz |
| [KULLANICILAR.md](KULLANICILAR.md) | Etki alanı, kullanıcı kuralları, raporlar, uyarılar |
| [AYARLAR.md](AYARLAR.md) | VPN, yedeklilik, IPS ayar örnekleri |
| [gorsel/grub.png](gorsel/grub.png), [gorsel/acilis.png](gorsel/acilis.png) | Sanal makineden alınan açılış görüntüleri |
| [gorsel/panel.png](gorsel/panel.png), [gorsel/kurallar.png](gorsel/kurallar.png), [gorsel/raporlar.png](gorsel/raporlar.png) | Panel görüntüleri, örnek veriyle |
| [gorsel/uyari.png](gorsel/uyari.png) | Kullanıcıya çıkan uyarı sayfası |
| **src/bozkurt** | |
| [\_\_init\_\_.py](../src/bozkurt/__init__.py), [\_\_main\_\_.py](../src/bozkurt/__main__.py) | Sürüm numarası ve başlangıç |
| [model.py](../src/bozkurt/model.py) | Ayarı okur ve doğrular; `packet-tracer` hesabı |
| [render.py](../src/bozkurt/render.py) | Ayardan nftables, Suricata, DNS, DHCP, VPN dosyalarını üretir |
| [motor.py](../src/bozkurt/motor.py) | Uygulama, süreli onay, geri alma, durum bilgisi |
| [akis.py](../src/bozkurt/akis.py) | Tehdit listelerini indirir ve süzer |
| [analiz.py](../src/bozkurt/analiz.py) | Kural analizi ve örnekler |
| [kimlik.py](../src/bozkurt/kimlik.py) | Active Directory/LDAP, yerel kullanıcı, oturumlar |
| [izci.py](../src/bozkurt/izci.py) | İstatistik, ihlal, hat ve servis denetimi (arka plan) |
| [portal.py](../src/bozkurt/portal.py) | Giriş ve uyarı sayfası |
| [bildirim.py](../src/bozkurt/bildirim.py) | Panel, e-posta ve SMS uyarıları |
| [depo.py](../src/bozkurt/depo.py) | Oturum, istatistik ve bildirim veritabanı |
| [api.py](../src/bozkurt/api.py) | Panelin kullandığı arayüz |
| [damga.py](../src/bozkurt/damga.py) | Zaman damgası alma, doğrulama, kayıt paketi |
| [cli.py](../src/bozkurt/cli.py) | Komut satırı |
| **sistem/betik** | |
| [ha-durum.sh](../sistem/betik/ha-durum.sh) | Yedek duvar devreye girince oturumları ve DHCP'yi devralır |
| [muhurle.sh](../sistem/betik/muhurle.sh) | Kayıtları mühürler ve mührü denetler |
| **sistem/cockpit** | |
| [branding.css](../sistem/cockpit/branding.css) | Panelin giriş ekranı |
| [bozkurt/manifest.json](../sistem/cockpit/bozkurt/manifest.json), [index.html](../sistem/cockpit/bozkurt/index.html), [bozkurt.css](../sistem/cockpit/bozkurt/bozkurt.css), [bozkurt.js](../sistem/cockpit/bozkurt/bozkurt.js) | Bozkurt panel sayfası |
| **sistem/plymouth** | |
| [bozkurt.plymouth](../sistem/plymouth/bozkurt.plymouth), [bozkurt.script](../sistem/plymouth/bozkurt.script) | Kurtlu açılış ekranı |
| **sistem/systemd** | |
| [bozkurt-duvar.service](../sistem/systemd/bozkurt-duvar.service) | Kuralları ağ açılmadan yükler |
| [bozkurt-acilis.service](../sistem/systemd/bozkurt-acilis.service) | Yarım kalan onayı geri alır, bant yönetimini açar |
| [bozkurt-akis.service](../sistem/systemd/bozkurt-akis.service), [.timer](../sistem/systemd/bozkurt-akis.timer) | Tehdit listesi güncellemesi |
| [bozkurt-imza.service](../sistem/systemd/bozkurt-imza.service), [.timer](../sistem/systemd/bozkurt-imza.timer) | Saldırı imzası güncellemesi |
| [bozkurt-muhur.service](../sistem/systemd/bozkurt-muhur.service), [.timer](../sistem/systemd/bozkurt-muhur.timer) | Gecelik kayıt mührü |
| [bozkurt-damga.service](../sistem/systemd/bozkurt-damga.service), [.timer](../sistem/systemd/bozkurt-damga.timer) | Alınamayan damgayı saatte bir yeniden dener |
| [bozkurt-izci.service](../sistem/systemd/bozkurt-izci.service) | İzleme ve uyarı servisi |
| [bozkurt-portal.service](../sistem/systemd/bozkurt-portal.service) | Giriş ve uyarı sayfası; yetkisiz hesapla çalışır |
| [bozkurt-netflow.service](../sistem/systemd/bozkurt-netflow.service) | NetFlow aktarımı |
| [suricata.conf](../sistem/systemd/suricata.conf) | Suricata'yı engelleyen (IPS) kipte çalıştırır |
| **sistem** | |
| [drop.conf](../sistem/drop.conf) | Uyarmak yerine engelleyecek imza grupları |
| [ulogd.conf](../sistem/ulogd.conf) | NAT oturum kaydı |
| [kurt.txt](../sistem/kurt.txt) | Konsoldaki harflerden kurt |
| **assets** (her görselin `.svg` kaynağı ve `.png` hâli) | |
| [uret.py](../assets/uret.py) | Bütün görselleri çizer |
| [banner](../assets/banner.png), [logo](../assets/logo.png), [topoloji](../assets/topoloji.png) | Belge ve panel görselleri |
| [grub](../assets/grub.png) | Açılış menüsü arka planı |
| [plymouth-logo](../assets/plymouth-logo.png), [yazi](../assets/yazi.png), [cubuk](../assets/cubuk.png), [cubuk-zemin](../assets/cubuk-zemin.png) | Açılış ekranı parçaları |
| **tests** | |
| [test_model.py](../tests/test_model.py) | Ayar denetimi testleri |
| [ag_testi.py](../tests/ag_testi.py) | Gerçek trafikle kural testi |
| [kullanici_testi.py](../tests/kullanici_testi.py) | Giriş, grup kuralı, uyarı sayfası, bildirim ve hat yedekleme testi |
| [damga_testi.py](../tests/damga_testi.py) | Zaman damgası testi (yerel sahte sunucuyla) |
| [tam.yaml](../tests/tam.yaml) | Bütün özellikleri açık örnek; içindeki şifreler sahtedir |

### Kurulumdan sonra makinedeki dosyalar

| Yol | İçerik |
|---|---|
| `/etc/bozkurt/calisan.yaml` | Geçerli ayar; **yedeklenecek dosya** |
| `/etc/bozkurt/aday.yaml` | Uygulanmamış değişiklik |
| `/etc/bozkurt/uretilen/` | Üretilen kurallar (elle değiştirmeyin) |
| `/etc/bozkurt/gizli-*`, `kullanicilar.json` | Bağlantı parolaları, yerel kullanıcılar |
| `/etc/bozkurt/uyari-ca.crt`, `uyari-ca.key` | Uyarı sayfası sertifikası; `.key` dosyasını kimseyle paylaşmayın |
| `/etc/bozkurt/dizin-kok.pem`, `portal.pem` | Etki alanı kök sertifikası, giriş sayfasının kendi sertifikası (isteğe bağlı) |
| `/var/lib/bozkurt/izleme.db` | İstatistik, ihlal ve bildirimler |
| `/etc/bozkurt/damga.sifre`, `damga-kok.pem` | Zaman damgası parolası ve sağlayıcının kök sertifikası |
| `/etc/bozkurt/drop.conf` | Engellenecek imza grupları; `setup.sh` yeniden çalışınca ilk hâline döner |
| `/var/lib/bozkurt/gecmis/` | Son 50 ayar |
| `/usr/local/sbin/bozkurt` | Komut |
| `/usr/local/lib/bozkurt/` | Program |
| `/var/log/bozkurt/` | Kayıtlar |
| `/etc/network/interfaces.bozkurt-yedek-*` | Kurulumdan önceki ağ ayarı |
