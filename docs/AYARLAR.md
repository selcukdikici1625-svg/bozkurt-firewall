# Ayar örnekleri

Bütün ayarlar tek dosyadadır. Panelde **Ayarlar**, komut satırında `configure terminal` → `edit` ile açılır. Her özelliğin açık olduğu tam örnek: [tests/tam.yaml](../tests/tam.yaml)

## Kural

Yukarıdan aşağı okunur, ilk eşleşen uygulanır, hiçbiri eşleşmezse trafik reddedilir. Yeni kurallar yalnız yeni oturumlara uygulanır; açık oturumu kesmek için `clear conn <ip>`.

```yaml
rules:
  - {id: 150, name: Mesai ici, from: personel, to: dis, service: [tcp/8443], action: permit,
     schedule: {days: [Monday, Friday], start: "08:00", end: "18:00"}}
```

Gün, çekirdekte UTC'ye göre belirlenir: gün kısıtlı kurallarda 00:00-03:00 arası bir önceki gün sayılır.

## Şubeyle IPsec

```yaml
vpn:
  sites:
    - {name: sube1, local_id: merkez.kurum.example, remote: 198.51.100.7, remote_id: sube1.kurum.example,
       psk: BURAYA-RASTGELE-EN-AZ-20-KARAKTER, local_networks: [10.10.0.0/20], remote_networks: [10.101.0.0/24]}
```

Şifre üretmek için: `openssl rand -hex 24`. Ayrıca `vpn` bölgesi için kural yazın.

## Uzak kullanıcılar (Cisco Secure Client / OpenConnect)

`vpn.remote_access.enabled: true` yapın, sonra `vpn-user add ayse`. Canlıda `/etc/ocserv/sunucu.crt` ve `sunucu.key` yerine geçerli bir sertifika koyun ve ikinci doğrulama adımı ekleyin (RADIUS ya da `/etc/ocserv/otp`).

## Active Directory

```yaml
dns_filter:
  internal: {kurum.lan: [10.50.0.10, 10.50.0.11]}
```

## Yedekli iki duvar

İki makinede de aynı ayarları kullanın; arayüz adresleri, `role` ve `peer` farklı olur. `vips` ağ geçidi adresleridir. Ayar değişikliği iki makineye ayrı ayrı uygulanır, DHCP kiraları eşlenmez.

```yaml
ha: {enabled: true, role: primary, interface: esleme, peer: 10.98.0.2, password: Abcd1234, vips: {wan: 203.0.113.4/29, personel1: 10.10.0.1/22}}
```

## IPS

İlk haftalar yalnız `/etc/bozkurt/drop.conf` içindeki gruplar trafiği düşürür, gerisi uyarır. `fail_open: true` iken Suricata durursa trafik **denetimsiz geçer**; `false` yaparsanız trafik **kesilir**. Hangisinin uygun olduğuna kurumunuz karar vermelidir.

## Kayıtlar

- `/var/log/bozkurt/oturum.log`: NAT oturumları
- `/var/log/bozkurt/duvar.log`: reddedilen trafik
- Mührü denetleme: `sudo /usr/local/lib/bozkurt/muhurle.sh --dogrula`

Mühür aynı makinededir; zaman damgası açık değilse root yetkisi olan biri bütün zinciri yeniden yazabilir. [Zaman damgasını](KILAVUZ.md#8-zaman-damgası) açın ve kayıtları `logging.remote_syslog` ile başka bir sunucuya da gönderin.

## Kurulumu geri alma

Ağ ayarının eski hâli `/etc/network/interfaces.bozkurt-yedek-*` olarak saklanır.
