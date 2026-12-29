# Kullanıcılar, raporlar ve uyarılar

Bütün ayarlar panelde yapılır. Parolalar ayar dosyasına yazılmaz.

1. [Etki alanını bağlama](#etki-alanını-bağlama)
2. [Kullanıcı nasıl tanınır?](#kullanıcı-nasıl-tanınır)
3. [Kullanıcı ve grup kuralları](#kullanıcı-ve-grup-kuralları)
4. [Yasak siteler](#yasak-siteler)
5. [Uyarı sayfası](#uyarı-sayfası)
6. [Raporlar](#raporlar)
7. [Yöneticiye uyarı](#yöneticiye-uyarı)
8. [Çalışanları bilgilendirme](#çalışanları-bilgilendirme)

## Etki alanını bağlama

**Kullanıcılar > Etki alanı** bölümünü doldurun:

| Alan | Örnek |
|---|---|
| Sunucular | `dc1.kurum.lan, dc2.kurum.lan` (sertifikadaki adla aynı) |
| Arama kökü | `DC=kurum,DC=lan` |
| Okuma hesabı | `bozkurt@kurum.lan`, yönetici olmayan sıradan bir hesap |

Bağlantı her zaman şifrelidir ve sunucunun sertifikası denetlenir. Etki alanınızın kök sertifikasını (PEM) `/etc/bozkurt/dizin-kok.pem` olarak kaydedin. Duvarın sunucu adlarını çözebilmesi için **Metin** sekmesinde `dns_filter: internal: {kurum.lan: [10.50.0.10]}` yazın.

Kaydedince **Bağlantıyı sına** ile bir kullanıcının gruplarını görün. İç içe gruplar da sayılır, kapalı hesaplar giremez. Grubu değişen kullanıcı en geç bir saatte güncellenir.

Etki alanı yoksa aynı sayfadan **yerel kullanıcı** ekleyin.

## Kullanıcı nasıl tanınır?

| Yol | Nasıl çalışır? |
|---|---|
| Giriş sayfası | Giriş isteyen bölgede internete çıkmak isteyen kişi `https://giris.kurum.lan` sayfasında kullanıcı adını ve parolasını yazar |
| Windows oturumu | Etki alanı denetleyicisi, Windows'a giren kullanıcıyı duvara bildirir; kişi ayrıca parola yazmaz |
| VPN | Uzak erişim VPN'ine bağlanan kullanıcı kendiliğinden tanınır |

**Kullanıcı girişini aç** kutusunu ve giriş isteyen bölgeleri işaretleyin. Yazıcı ve kamera gibi giriş yapamayan cihazları **Giriş istenmeyen adresler** alanına yazın.

**Windows oturumlarını bildirme**

1. Bir anahtar üretin: `openssl rand -hex 32`. Panelde **Bildirim anahtarı** alanına, denetleyicinin adresini de üstündeki alana yazın.
2. Denetleyicide uyarı sertifikasını yükleyin ([aşağıda](#sertifikayı-dağıtma)).
3. Denetleyicide yönetici PowerShell'de çalıştırın:

   ```powershell
   .\etki-alani-oturum-bildir.ps1 -Kur -Portal giris.kurum.lan
   ```

Kullanıcı adres (IP) ile eşlenir. Uzak masaüstü sunucusu gibi birçok kişinin aynı adresi paylaştığı makinelerde ayırt edilemez.

## Kullanıcı ve grup kuralları

Kural penceresinde **Kullanıcılar** ya da **Gruplar** alanını doldurun. Boşsa kural herkese uygulanır. Komut satırında:

```text
rule 200 permit from personel to sunucu service mssql group "Muhasebe" name "Muhasebe SQL"
rule 60 reject from any to dis user stajyer1 alert
```

Bir kişi için ne olacağını önceden görmek: `packet-tracer personel tcp 10.10.0.50 10.50.0.30 1433 user ali`

Kuralda **ihlal say ve yöneticiyi uyar** kutusu işaretliyse engellenen deneme kullanıcı adıyla raporlara yazılır.

## Yasak siteler

**Kullanıcılar > Yasak siteler** alanına her satıra bir alan adı yazın. Alt alan adları da kapanır. **IPS'te de engelle** kutusu, başka DNS kullananları da durdurur.

## Uyarı sayfası

![Uyarı sayfası](gorsel/uyari.png)

Yasak bir siteye giren kişi, yanıp sönen ünlemli bu sayfayı görür: kullanıcı adı, cihaz adresi, site, zaman ve belirlediğiniz metin. Boş bırakırsanız hazır metin kullanılır; erişimin yasak olduğunu, denemenin kaydedildiğini ve yinelenirse idari işlem yapılabileceğini bildirir. Metni hukuk biriminize onaylatın.

### Sertifikayı dağıtma

Sitelerin çoğu HTTPS kullanır. Tarayıcı, duvarın sayfasını ancak **Bozkurt uyarı sertifikası** bilgisayarda yüklüyse gösterir; yoksa site yine engellenir ama kullanıcı sertifika hatası görür.

1. `http://giris.kurum.lan/kok.crt` adresinden sertifikayı indirin.
2. Grup İlkesi'nde şuraya ekleyin: Bilgisayar Yapılandırması > Windows Ayarları > Güvenlik Ayarları > Ortak Anahtar İlkeleri > Güvenilen Kök Sertifika Yetkilileri.
3. Firefox için "kurumsal kökleri kullan" ilkesini açın.

Bozkurt bu sertifikayla yalnız yasak sitelerin ve giriş sayfasının adına sertifika üretir. Diğer sitelerin şifresini çözmez, içeriğini görmez. Yine de `/etc/bozkurt/uyari-ca.key` dosyasını ele geçiren biri istediği siteyi taklit edebilir; yedekleri koruyun.

### Ekrana pencere açma

Tarayıcı dışındaki denemelerde de uyarı göstermek için [uyari-penceresi.ps1](../istemci/uyari-penceresi.ps1) betiğini Grup İlkesi ile oturum açma betiği olarak dağıtın. Betik yalnız bu bilgisayarın uyarılarını sorar.

## Raporlar

![Raporlar](gorsel/raporlar.png)

*Görüntüdeki veriler örnektir.*

**Raporlar** sekmesinde **Site istatistiği tut** kutusunu işaretleyin; IPS açık olmalıdır. Kullanıcı adına tıklayınca o kişinin siteleri, ihlalleri ve oturumları açılır. Kişi raporunu kimin açtığı kayda geçer. Kayıtlar 90 gün sonra silinir; süreyi değiştirebilirsiniz.

Raporu doğru okumak için:

- Sayılar **bağlantı** sayısıdır, süre ya da sayfa sayısı değildir. Tek bir sayfa onlarca bağlantı açabilir.
- **Sayfayı açtı:** tarayıcı yasak siteyi açmak istedi ve uyarı sayfası gösterildi.
- **Alan adı sorgusu:** yalnız adı soruldu. Başka bir sayfadaki reklam ya da arka plandaki bir program da bunu yapabilir. Tek başına kişi hakkında işlem dayanağı yapmayın.
- Bir hesabı başkası kullanmış olabilir.
- Adını gizleyen bağlantılar (ECH, kişisel VPN) görünmez. **Örnekten ekle** listesindeki "Kisisel VPN kapali" kuralı bunu azaltır.

## Yöneticiye uyarı

**Bildirimler** sekmesinde e-posta ve SMS'i ayarlayıp **Sınama gönder** ile deneyin.

| Olay | Hazır ayar |
|---|---|
| Yasak alana erişim denemesi | Panel, e-posta |
| Saldırı ya da zararlı alan adı engellendi | Panel, e-posta |
| İnternet hattı kesildi ya da geri geldi | Panel, e-posta, SMS |
| Servis durdu, etki alanına ulaşılamıyor | Panel, e-posta, SMS |
| Yönetim ekranında 5 başarısız giriş | Panel, e-posta |
| Disk ya da bağlantı tablosu %85 doldu | Panel, e-posta, SMS |
| Zaman damgası alınamadı | Panel, e-posta |
| Ayar değişti | Panel |

- **SMS:** NetGSM için kullanıcı kodu, API parolası ve onaylı başlık gerekir. Başka sağlayıcıda, içinde `{telefon}`, `{mesaj}` ve isteğe bağlı `{sifre}` geçen HTTPS adresini yazın.
- **Panel:** kritik olayda üstte yanıp sönen ünlemli şerit çıkar. **Masaüstü bildirimini aç** düğmesi, sayfa açıkken bilgisayar bildirimi gösterir.
- Aynı uyarı 30 dakikada bir yinelenir. Saatte en çok 60 e-posta ve 20 SMS gider; fazlası yalnız panelde görünür.
- İnternet hattı tek ise kesinti sırasında dışarıdaki e-posta ve SMS servisine ulaşılamaz. Bunun için ikinci bir hat ya da kurum içi posta sunucusu gerekir.

## Çalışanları bilgilendirme

Kim, hangi siteye girdi kaydı kişisel veridir. Site istatistiği bu yüzden **kapalı** gelir. Açmadan önce:

1. Çalışanlara neyin, neden, ne kadar süreyle kaydedildiğini yazılı bildirin (KVKK aydınlatma metni).
2. Bilişim kullanım politikanızda yasak siteleri ve yaptırımı yazın.
3. Raporlara kimin bakabileceğini belirleyin; panele giren herkes raporları görür.
4. Metinleri ve saklama süresini hukuk biriminize onaylatın.
