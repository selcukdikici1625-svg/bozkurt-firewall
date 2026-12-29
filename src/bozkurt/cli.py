"""Cisco IOS/ASA alışkanlığına yakın komut satırı. IOS ile birebir uyumlu değildir."""
import cmd
import datetime
import getpass
import json
import os
import pathlib
import re
import shlex
import subprocess
import sys
from . import SURUM, analiz, damga, depo, model, motor

GIZLE = re.compile(r"((?:psk|password|key): )([^,}\n]+)")
KISA = {"sh": "show", "conf": "configure", "wr": "write", "ex": "exit", "int": "interfaces", "run": "running-config", "acc": "access-list"}


def bayt(n):
    for b in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or b == "TB":
            return f"{n:.0f} {b}" if b == "B" else f"{n:.1f} {b}"
        n /= 1024


def tablo(baslik, satir):
    s = [baslik] + [[str(x) for x in r] for r in satir]
    g = [max(len(r[i]) for r in s) for i in range(len(baslik))]
    for n, r in enumerate(s):
        print("  ".join(x.ljust(w) for x, w in zip(r, g)).rstrip())
        if n == 0:
            print("  ".join("-" * w for w in g))


def tarih(z):
    return datetime.datetime.fromtimestamp(z).strftime("%d.%m.%Y %H:%M") if z else "-"


def ihlaller(l):
    tablo(["Zaman", "Kullanıcı", "Adres", "Hedef", "Sayı", "Uyarı sayfası"], [[tarih(x["zaman"]), x["kullanici"], x["ip"], x["hedef"], x["adet"], ("onayladı" if x["onay"] else "gördü") if x["sayfa"] else "-"] for x in l])


def parola_oku(soru):
    return getpass.getpass(soru + ": ") if sys.stdin.isatty() else sys.stdin.readline().rstrip("\n")


def dis(*k):
    """Etkileşimli dış komut; Ctrl-C yalnız onu durdurur."""
    try:
        subprocess.run(k)
    except KeyboardInterrupt:
        print()
    except FileNotFoundError:
        print(f"% {k[0]} kurulu değil")


def hedef(x):
    if not (model.eslesir(model.ALAN, x) or re.fullmatch(r"[\d.]+", x)):
        raise model.Hata(f"geçersiz hedef: {x}")
    return x


SHOW = {
    "version": "Sürüm ve çalışma süresi", "running-config": "Çalışan yapılandırma (şifreler gizli)", "candidate-config": "Henüz uygulanmamış yapılandırma",
    "diff": "Çalışan ile aday arasındaki fark", "interfaces": "Arayüzler", "zones": "Bölgeler", "access-list": "Kurallar ve isabet sayıları", "nat": "NAT kuralları",
    "conn": "Oturum tablosu [ip]", "route": "Yönlendirme tablosu", "ospf": "OSPF komşuları", "bgp": "BGP özeti", "vpn": "VPN oturumları", "failover": "Yedeklilik durumu",
    "ips": "Son IPS alarmları", "threat-detection": "Koruma sayaçları", "dhcp": "DHCP kiraları", "arp": "ARP tablosu", "services": "Servis durumu", "logging": "Son kayıtlar", "analysis": "Kural analizi (adaydaki kurallar)", "users": "Açık kullanıcı oturumları", "user": "Bir kullanıcının son 7 günü: show user <ad>", "top-sites": "Son 7 günde en çok girilen siteler", "violations": "Son ihlaller", "alerts": "Son bildirimler", "wan": "İnternet hatları", "timestamp": "Zaman damgası durumu", "history": "Önceki yapılandırmalar",
}


class Ortak(cmd.Cmd):
    def onecmd(self, s):
        s = s.strip()
        if s.endswith("?"):
            self.do_help(s[:-1].strip())
            return False
        p = s.split(" ", 1)
        if p[0] in KISA:
            s = " ".join([KISA[p[0]]] + p[1:])
        try:
            return super().onecmd(s)
        except model.Hata as e:
            print(f"% {e}")
        except KeyboardInterrupt:
            print()
        except (ValueError, IndexError) as e:
            print(f"% Komut anlaşılamadı ({e}). Yardım: help")
        except OSError as e:
            print(f"% {e}")

    def emptyline(self):
        pass

    def default(self, s):
        if s == "EOF":
            print()
            return self.do_exit("")
        print(f"% Bilinmeyen komut: {s}. Yardım: help")

    def do_help(self, k):
        if k == "show":
            for a, b in SHOW.items():
                print(f"  show {a:<18}{b}")
            return
        for ad in sorted(x[3:] for x in dir(self) if x.startswith("do_") and x not in ("do_help", "do_EOF")):
            d = getattr(self, "do_" + ad).__doc__
            if d and (not k or ad.replace("_", "-") == k):
                print(f"  {d.strip()}")

    # ---- ortak komutlar
    def do_show(self, a):
        """show <konu>                        Bilgi göster (liste: help show)"""
        p = a.split()
        if not p:
            return self.do_help("show")
        k = KISA.get(p[0], p[0])
        uy = [x for x in SHOW if x.startswith(k)]
        if k in SHOW:
            uy = [k]
        if len(uy) != 1:
            raise model.Hata("Belirsiz ya da bilinmeyen konu. Liste: help show")
        getattr(self, "s_" + uy[0].replace("-", "_"))(p[1:])

    def s_version(self, a):
        d = motor.durum()
        print(f"Bozkurt Güvenlik Duvarı {SURUM}  ad: {d['ad']}\nÇalışma süresi: {datetime.timedelta(seconds=d['calisma'])}\n"
              f"Oturum: {d['oturum']} / {d['oturum_ust']}   Yük: {d['yuk']:.2f} ({d['cekirdek']} çekirdek)   Bellek: %{d['bellek']}")
        if d["onay_bekliyor"]:
            print("! Onay bekleyen değişiklik var: confirm ya da rollback")

    def s_running_config(self, a):
        print(GIZLE.sub(r"\1<gizli>", motor.CALISAN.read_text()))

    def s_candidate_config(self, a):
        print(GIZLE.sub(r"\1<gizli>", motor.aday_metni()))

    def s_diff(self, a):
        print(GIZLE.sub(r"\1<gizli>", motor.fark()) or "Fark yok")

    def s_interfaces(self, a):
        tablo(["Ad", "Aygıt", "Bölge", "Adres", "Durum", "Gelen", "Giden"],
              [[i["ad"], i["aygit"], i["bolge"], i["adres"], i["durum"], bayt(i["rx"]), bayt(i["tx"])] for i in motor.durum()["arayuzler"]])

    def s_zones(self, a):
        m = self.calisan()
        tablo(["Bölge", "Tür", "Aygıtlar", "Duvara açık servisler"], [[z, "dış" if m.dis_mi(z) else "iç", ",".join(m.bolge_aygitlari(z)) or "-", ",".join(model.liste(o.get("services"))) or "-"] for z, o in m.c["zones"].items()])

    def s_access_list(self, a):
        m, s = self.calisan(), motor.sayaclar()
        y = lambda x: ",".join(map(str, model.liste(x)))
        tablo(["No", "İşlem", "Nereden", "Nereye", "Kaynak", "Hedef", "Servis", "İsabet", "Ad"],
              [[r["id"], r["action"] + ("*" if r.get("disabled") else ""), y(r.get("from", "any")), y(r.get("to", "any")), y(r.get("source", "any")), y(r.get("destination", "any")), y(r.get("service", "any")),
                s.get(f"kural:{r['id']}", [0])[0], r.get("name", "")] for r in m.c["rules"]])
        print(f"Örtük deny isabeti: {s.get('ortuk-ret', [0])[0]}")

    def s_nat(self, a):
        n = self.calisan().c["nat"]
        print("PAT bölgeleri:", ", ".join(model.liste(n.get("masquerade"))) or "-", "| havuz:", n.get("pool", "arayüz adresi"))
        for p in model.liste(n.get("port_forwards")):
            print(f"yönlendirme {p['name']}: {p.get('external_ip', 'dış arayüz')} {p['service']} -> {p['to']}{':' + str(p['to_port']) if p.get('to_port') else ''}")
        for p in model.liste(n.get("static")):
            print(f"statik {p['external_ip']} <-> {p['internal_ip']}")

    def s_conn(self, a):
        if a:
            model.adres4(a[0], "conn")
            g = {x for y in ("-s", "-d") for x in motor.calistir("conntrack", "-L", y, a[0])[1].splitlines() if "flow entries" not in x}
            print("\n".join(sorted(g)[:200]) or "Oturum yok")
        else:
            print(motor.calistir("conntrack", "-C")[1], "oturum. Ayrıntı: show conn <ip>")

    def s_route(self, a):
        dis("ip", "-4", "route", "show", "table", "main")

    def s_ospf(self, a):
        dis("vtysh", "-c", "show ip ospf neighbor")

    def s_bgp(self, a):
        dis("vtysh", "-c", "show bgp summary")

    def s_vpn(self, a):
        print("-- Şubeler (IKEv2)", flush=True)
        dis("swanctl", "--list-sas")
        print("-- Uzak kullanıcılar", flush=True)
        dis("occtl", "show", "users")

    def s_failover(self, a):
        h = self.calisan().ha()
        if not h:
            return print("Yedeklilik kapalı")
        p = pathlib.Path("/run/bozkurt-ha")
        print(f"Rol: {h['role']}  Şu an: {p.read_text().strip() if p.exists() else 'bilinmiyor'}  Eş: {h['peer']}", flush=True)
        dis("conntrackd", "-s")

    def s_ips(self, a):
        tablo(["Zaman", "Kaynak", "Hedef", "İşlem", "İmza"], [[x["zaman"], x["kaynak"], x["hedef"], x["islem"], x["imza"]] for x in motor.ips_alarmlari(30)])

    def s_threat_detection(self, a):
        tablo(["Koruma", "Düşürülen paket"], [[k, v[0]] for k, v in motor.sayaclar().items() if not k.startswith(("kural:", "pf:"))])

    def s_dhcp(self, a):
        p = pathlib.Path("/var/lib/kea/kea-leases4.csv")
        k = {}
        for s in p.read_text().splitlines()[1:] if p.exists() else []:
            f = s.split(",")
            if len(f) > 9 and float(f[4] or 0) > datetime.datetime.now().timestamp() and f[9] == "0":
                k[f[0]] = [f[0], f[1], f[8], datetime.datetime.fromtimestamp(int(f[4])).strftime("%d.%m %H:%M")]
        tablo(["Adres", "MAC", "Ad", "Bitiş"], k.values())
        print(f"Toplam: {len(k)}")

    def s_arp(self, a):
        dis("ip", "-4", "neigh", "show")

    def s_services(self, a):
        tablo(["Servis", "Durum"], [[x["ad"], x["durum"]] for x in motor.durum()["servisler"]])

    def s_logging(self, a):
        dis("tail", "-n", "40", "/var/log/bozkurt/duvar.log")

    def s_analysis(self, a):
        m = model.Model(model.oku(motor.aday_metni()))
        b = analiz.analiz(m, None if motor.ADAY.exists() else motor.sayaclar(), float(motor._oku("/proc/uptime", "0").split()[0]))
        for x in b:
            print(f"{({'hata': '!!', 'uyari': ' !', 'bilgi': '  '}[x['onem']])} {'kural ' + str(x['kural']) if x['kural'] else 'NAT'}: {x['baslik']}. {x['aciklama']}")
        print(f"{sum(x['onem'] == 'hata' for x in b)} hata, {sum(x['onem'] == 'uyari' for x in b)} uyarı, {sum(x['onem'] == 'bilgi' for x in b)} bilgi")

    def s_users(self, a):
        tablo(["Kullanıcı", "Adres", "Kaynak", "Başlangıç", "Gruplar"], [[o["kullanici"], o["ip"], o["kaynak"], tarih(o["bas"]), ", ".join(o["gruplar"])[:60]] for o in depo.oturumlar()])

    def s_user(self, a):
        from . import api
        if not a:
            raise model.Hata("Kullanım: show user <ad>")
        r = api.rapor({"kullanici": " ".join(a)})
        tablo(["Site", "Bağlantı", "Gün", "Son"], [[x["alan"], x["adet"], x["gun"], tarih(x["son"])] for x in r["siteler"][:30]])
        print("\nİhlaller:")
        ihlaller(r["ihlaller"][:20])

    def s_top_sites(self, a):
        tablo(["Site", "Bağlantı", "Kullanıcı"], [[x["alan"], x["adet"], x["kullanici"]] for x in depo.rapor(7)["siteler"][:30]])

    def s_violations(self, a):
        ihlaller(depo.rapor(30)["ihlaller"][:40])

    def s_alerts(self, a):
        tablo(["Zaman", "Tür", "Başlık", "E-posta", "SMS"], [[tarih(x["zaman"]), x["tur"], x["baslik"][:70], x["eposta"] or "-", x["sms"] or "-"] for x in depo.sor("SELECT * FROM bildirim ORDER BY id DESC LIMIT 30")])

    def s_wan(self, a):
        p = motor.VAR / "hatlar.json"
        tablo(["Hat", "Aygıt", "Durum", "Denetim"], [[k, v.get("aygit"), "çalışıyor" if v["calisiyor"] else "KESİK", tarih(v["son"])] for k, v in (json.loads(p.read_text()) if p.exists() else {}).items()])

    def s_timestamp(self, a):
        o = damga.ozet()
        print(f"Zaman damgası: {'açık, sağlayıcı ' + o['saglayici'] if o['acik'] else 'KAPALI (açmak için logging.timestamp)'}")
        print("Son damga:", datetime.datetime.fromtimestamp(o["son"]).strftime("%d.%m.%Y %H:%M:%S") if o["son"] else "yok", f"| toplam: {o['adet']}")
        print("Bekleyen kayıt:", "var" if o["bekliyor"] else "yok", "| kök sertifika:", "tanımlı" if o["kok"] else "TANIMLI DEĞİL")
        if o["bakiye"] is not None:
            print("Son bilinen kontör:", o["bakiye"])
        if o["hata"]:
            print("SON HATA:", o["hata"])

    def s_history(self, a):
        for p in sorted(motor.GECMIS.glob("*.yaml"), reverse=True):
            print(p.stem)

    def calisan(self):
        return model.Model(model.oku(motor.CALISAN.read_text()))

    def do_commit(self, a):
        """commit [confirm <dakika>]           Adayı uygula; confirm ile onaylanmazsa geri döner"""
        p = a.split()
        dk = 0
        if p:
            if p[0] not in ("confirm", "confirmed"):
                raise model.Hata("Kullanım: commit [confirm <dakika>]")
            dk = int(p[1]) if len(p) > 1 else 5
            if not 1 <= dk <= 60:
                raise model.Hata("Dakika 1-60 olmalı")
        for u in motor.commit(dk):
            print("UYARI:", u)
        print(f"Uygulandı. {dk} dakika içinde 'confirm' yazmazsanız geri alınır." if dk else "Uygulandı ve kaydedildi.")

    def do_confirm(self, a):
        """confirm                            Süreli değişikliği kalıcı yap"""
        motor.confirm()
        print("Onaylandı.")

    def do_rollback(self, a):
        """rollback                           Bir önceki yapılandırmaya dön"""
        for u in motor.geri_al():
            print("UYARI:", u)
        print("Geri alındı.")

    def do_discard(self, a):
        """discard                            Uygulanmamış değişiklikleri at"""
        motor.ADAY.unlink(missing_ok=True)
        print("Aday silindi.")

    def do_exit(self, a):
        """exit                               Çık"""
        return True

    do_end = do_quit = lambda self, a: True


class Ana(Ortak):
    def __init__(self):
        super().__init__()
        try:
            ad = self.calisan().c["system"]["hostname"]
        except (OSError, model.Hata):
            ad = "bozkurt"
        self.prompt = f"{ad}# "

    def do_configure(self, a):
        """configure terminal                 Yapılandırma kipine gir"""
        Yapilandir(self.prompt[:-2]).cmdloop()

    def do_write(self, a):
        """write memory                       commit ile aynı"""
        self.do_commit("")

    def do_ping(self, a):
        """ping <hedef>                       ICMP denemesi"""
        dis("ping", "-c", "5", "--", hedef(a.strip()))

    def do_traceroute(self, a):
        """traceroute <hedef>                 Yol izleme"""
        dis("traceroute", "-n", "--", hedef(a.strip()))

    def do_capture(self, a):
        """capture <arayüz> [host <ip>] [port <n>]   100 paket yakala"""
        m, p = self.calisan(), a.split()
        i = next((i for i in m.arayuzler() if p and i["name"] == p[0]), None)
        if not i:
            raise model.Hata("Arayüz yok. Liste: show interfaces")
        f, s = [], p[1:]
        while s:
            if s[0] == "host":
                f += ["and", "host", str(model.adres4(s[1], "host"))]
            elif s[0] == "port":
                f += ["and", "port", str(int(s[1]))]
            else:
                raise model.Hata("Kullanım: capture <arayüz> [host <ip>] [port <n>]")
            s = s[2:]
        dis("tcpdump", "-nn", "-c", "100", "-i", m.aygit(i), *f[1:])

    def do_packet_tracer(self, a):
        """packet-tracer <bölge> <tcp|udp|icmp> <kaynak> <hedef> [port] [user <ad>]   Hangi kurala takılır?"""
        from . import kimlik
        a, _, kul = a.partition(" user ")
        p, kul, m = a.split(), kul.strip().lower() or None, self.calisan()
        if len(p) not in (4, 5) or p[1] not in ("tcp", "udp", "icmp"):
            raise model.Hata("Kullanım: packet-tracer <bölge> <tcp|udp|icmp> <kaynak-ip> <hedef-ip> [port]")
        k, adim = m.izle(p[0], p[1], p[2], p[3], int(p[4]) if len(p) > 4 else 0, datetime.datetime.now(), kul, kimlik.gruplar(m.c, kul) if kul else ())
        print("\n".join(adim) + f"\nSONUÇ: {k.upper()}")

    def do_clear(self, a):
        """clear conn <ip>                    Bir adresin oturumlarını kapat"""
        p = a.split()
        if len(p) != 2 or p[0] != "conn":
            raise model.Hata("Kullanım: clear conn <ip>")
        x = str(model.adres4(p[1], "clear"))
        motor.calistir("conntrack", "-D", "-s", x), motor.calistir("conntrack", "-D", "-d", x)
        print("Oturumlar kapatıldı.")

    def do_vpn_user(self, a):
        """vpn-user add|delete <ad>           Uzak erişim kullanıcısı"""
        p = a.split()
        if len(p) != 2 or p[0] not in ("add", "delete") or not model.eslesir(model.AD, p[1]):
            raise model.Hata("Kullanım: vpn-user add|delete <ad>")
        dis("ocpasswd", "-c", "/etc/ocserv/ocpasswd", *(["-d"] if p[0] == "delete" else []), p[1])

    def do_secret(self, a):
        """secret smtp|sms|ldap|agent|timestamp   Bağlantı parolalarını gir (ayar dosyasına yazılmaz)"""
        ad = a.strip()
        depo.gizli_yol(ad)
        depo.gizli_yaz(ad, parola_oku(depo.GIZLI[ad]))
        print("Kaydedildi.")

    def do_user(self, a):
        """user add <ad> [grup,grup] | password <ad> | delete <ad> | logout <ip> | test <ad>   Yerel kullanıcılar, oturum kapatma, dizin sınaması"""
        from . import api, kimlik
        p = shlex.split(a)
        if len(p) < 2 or p[0] not in ("add", "password", "delete", "logout", "test"):
            raise model.Hata("Kullanım: user add <ad> [grup,grup] | password <ad> | delete <ad> | logout <ip> | test <ad>")
        if p[0] in ("add", "password"):
            kimlik.yerel_yaz(p[1], parola_oku("Parola"), p[2].split(",") if len(p) > 2 else [] if p[0] == "add" else None)
        elif p[0] == "delete":
            kimlik.yerel_yaz(p[1], sil=True)
        elif p[0] == "logout":
            api.oturum_kapat({"ip": p[1]})
        else:
            s = api.dizin_sina({"ad": p[1]})
            return print(f"{s['dn']}\nGruplar: {', '.join(s['gruplar']) or '-'}")
        print("Tamam.")

    def do_alert_test(self, a):
        """alert-test email|sms               Sınama iletisi gönder"""
        from . import api
        api.bildirim_sina({"kanal": a.strip()})
        print("Gönderildi.")

    def do_timestamp(self, a):
        """timestamp now|verify|credit|password|export <YYYYAAGG> <YYYYAAGG>   Zaman damgası al, doğrula, kontör sor, parola gir, kayıt paketi çıkar"""
        p = a.split() or [""]
        if p[0] == "now":
            motor.calistir("/usr/local/lib/bozkurt/muhurle.sh", sure=3600)
            print(damga.damgala(elle=True))
        elif p[0] == "verify":
            sag, s = damga.hepsini_dogrula()
            if not sag:
                raise model.Hata("\n".join(s + ["SONUÇ: SORUN VAR"]))
            print("\n".join(s + ["SONUÇ: SAĞLAM"]))
        elif p[0] == "credit":
            print("Kalan kontör:", damga.bakiye())
        elif p[0] == "password":
            self.do_secret("timestamp")
        elif p[0] == "export" and len(p) == 3:
            print("Paket hazır:", damga.paket(p[1], p[2]))
        else:
            raise model.Hata("Kullanım: timestamp now|verify|credit|password|export <YYYYAAGG> <YYYYAAGG>")

    def do_update(self, a):
        """update feeds|ips                   Tehdit listelerini ya da IPS imzalarını güncelle"""
        if a.strip() not in ("feeds", "ips"):
            raise model.Hata("Kullanım: update feeds|ips")
        dis("systemctl", "start", "bozkurt-akis.service" if a.strip() == "feeds" else "bozkurt-imza.service")

    def do_reload(self, a):
        """reload                             Duvarı yeniden başlat"""
        if input("Yeniden başlatılsın mı? [evet/hayır] ").strip() == "evet":
            dis("systemctl", "reboot")

    def default(self, s):
        p = s.split(" ", 1)
        if p[0] in ("packet-tracer", "vpn-user", "alert-test"):
            return getattr(self, "do_" + p[0].replace("-", "_"))(p[1] if len(p) > 1 else "")
        return super().default(s)


class Yapilandir(Ortak):
    def __init__(self, ad):
        super().__init__()
        self.prompt = f"{ad}(config)# "

    def degistir(self, f):
        c = model.oku(motor.aday_metni())
        f(c)
        motor.aday_yaz(model.yaz(c))

    def do_edit(self, a):
        """edit                               Bütün ayarları metin düzenleyicide aç"""
        g = motor.VAR / "duzenle.yaml"
        motor.yaz(g, motor.aday_metni())
        try:
            while True:
                subprocess.run([os.environ.get("BZK_EDITOR", "nano"), str(g)])
                try:
                    motor.aday_yaz(g.read_text())
                    return print("Aday kaydedildi. Uygulamak için: commit confirm 5")
                except model.Hata as e:
                    print(f"% {e}")
                    if input("Yeniden düzenle? [E/h] ").strip().lower() == "h":
                        return
        finally:
            g.unlink(missing_ok=True)

    def do_hostname(self, a):
        """hostname <ad>"""
        self.degistir(lambda c: c["system"].update(hostname=a.strip()))

    def do_object(self, a):
        """object network|service <ad> <değer...>   Örnek: object network web 10.50.0.10"""
        t, ad, *v = a.split()
        t = {"network": "networks", "service": "services"}[t]
        if not v:
            raise model.Hata("Değer gerekli")
        self.degistir(lambda c: c["objects"].setdefault(t, {}).update({ad: v}))

    def do_rule(self, a):
        """rule <no> permit|deny|reject from <bölge> to <bölge> [source X] [destination Y] [service Z] [user A,B] [group "G"] [name "..."] [log] [alert]"""
        p = shlex.split(a)
        r = {"id": int(p[0]), "action": p[1]}
        p = p[2:]
        while p:
            k = p.pop(0)
            if k in ("log", "alert"):
                r[k] = True
            elif k in ("user", "group"):
                r[k + "s"] = p.pop(0).split(",")
            elif k in ("from", "to", "source", "destination", "service", "name"):
                v = p.pop(0)
                r[k] = v if k == "name" or "," not in v else v.split(",")
            else:
                raise model.Hata(f"Bilinmeyen sözcük: {k}")

        def f(c):
            c["rules"] = [x for x in c["rules"] if x["id"] != r["id"]] + [r]
        self.degistir(f)

    def do_rule_template(self, a):
        """rule-template list | add <id>      Hazır kural örnekleri"""
        p = a.split() or ["list"]
        if p[0] == "list":
            return tablo(["Id", "Grup", "Başlık", "Açıklama"], [[o["id"], o["category"], o["title"], o["description"]] for o in analiz.ornekler()])
        if p[0] != "add" or len(p) != 2:
            raise model.Hata("Kullanım: rule-template list | add <id>")
        no = []
        self.degistir(lambda c: no.append(analiz.ornek_ekle(c, p[1])))
        print(f"Kural {no[0]} adaya eklendi. Değerlerini düzenleyin, sonra: do show analysis")

    def do_rule_renumber(self, a):
        """rule-renumber                      Kuralları sırayı bozmadan 10'ar numaralar"""
        self.degistir(analiz.yeniden_numarala)

    def default(self, s):
        p = s.split(" ", 1)
        if p[0] in ("rule-template", "rule-renumber"):
            return getattr(self, "do_" + p[0].replace("-", "_"))(p[1] if len(p) > 1 else "")
        return super().default(s)

    def do_nat(self, a):
        """nat <ad> <servis> to <iç-ip> [port]   Dışarıdan içeri port yönlendirme"""
        p = a.split()
        if len(p) not in (4, 5) or p[2] != "to":
            raise model.Hata("Kullanım: nat <ad> <servis> to <iç-ip> [port]")
        y = {"name": p[0], "service": p[1], "to": p[3], **({"to_port": int(p[4])} if len(p) > 4 else {})}

        def f(c):
            c["nat"]["port_forwards"] = [x for x in model.liste(c["nat"].get("port_forwards")) if x["name"] != p[0]] + [y]
        self.degistir(f)

    def do_ip(self, a):
        """ip route <ağ/maske> <geçit>"""
        p = a.split()
        if len(p) != 3 or p[0] != "route":
            raise model.Hata("Kullanım: ip route <ağ/maske> <geçit>")

        def f(c):
            c["routing"]["static"] = [x for x in model.liste(c["routing"].get("static")) if x["network"] != p[1]] + [{"network": p[1], "via": p[2]}]
        self.degistir(f)

    def do_block(self, a):
        """block domain <alan>                Alan adını DNS ve TLS adında engelle"""
        k, x = a.split()
        if k != "domain":
            raise model.Hata("Kullanım: block domain <alan>")

        def f(c):
            for b, y in (("dns_filter", "blocked"), ("ips", "block_domains")):
                c[b][y] = sorted(set(model.liste(c[b].get(y))) | {x.lower()})
        self.degistir(f)

    def do_no(self, a):
        """no rule <no> | no nat <ad> | no object network|service <ad> | no ip route <ağ> | no block domain <alan>"""
        p = a.split()

        def cikar(l, k, v):
            y = [x for x in model.liste(l) if str(x[k]) != v]
            if len(y) == len(model.liste(l)):
                raise model.Hata(f"Bulunamadı: {v}")
            return y

        def f(c):
            if p[0] == "rule":
                c["rules"] = cikar(c["rules"], "id", p[1])
            elif p[0] == "nat":
                c["nat"]["port_forwards"] = cikar(c["nat"].get("port_forwards"), "name", p[1])
            elif p[0] == "object":
                if c["objects"][p[1] + "s"].pop(p[2], None) is None:
                    raise model.Hata(f"Bulunamadı: {p[2]}")
            elif p[:2] == ["ip", "route"]:
                c["routing"]["static"] = cikar(c["routing"].get("static"), "network", p[2])
            elif p[:2] == ["block", "domain"]:
                for b, y in (("dns_filter", "blocked"), ("ips", "block_domains")):
                    c[b][y] = [x for x in model.liste(c[b].get(y)) if x != p[2].lower()]
            else:
                raise model.Hata("Kullanım: help no")
        self.degistir(f)

    def do_do(self, a):
        """do <komut>                         Ana kip komutu çalıştır"""
        Ana().onecmd(a)


def main():
    a = sys.argv[1:]
    if os.geteuid():
        os.execvp("sudo", ["sudo", "/usr/local/sbin/bozkurt", *a])
    os.umask(0o077)
    try:
        if a == ["status", "--json"]:
            print(json.dumps(motor.durum(), ensure_ascii=False))
        elif a == ["candidate-get"]:
            print(motor.aday_metni(), end="")
        elif a == ["candidate-set"]:
            motor.aday_yaz(sys.stdin.read())
            print("Aday geçerli ve kaydedildi.")
        elif a == ["auto-rollback"]:
            motor.geri_al(otomatik=True)
        elif a[:1] == ["api"] and len(a) == 2:
            from . import api
            print(api.calistir(a[1], sys.stdin.read()))
        elif a == ["damga-dene"]:            # zamanlayıcı
            print(damga.damgala())
        elif a == ["feeds-update"]:
            from . import akis
            akis.guncelle()
        elif a == ["boot-render"]:           # kurulum: yalnız dosyaları yazar, canlı ağa dokunmaz
            for u in motor.uygula(motor.CALISAN.read_text(), onyukleme=True):
                print("UYARI:", u)
        elif a:
            Hatali.hata = False
            Hatali().onecmd(" ".join(shlex.quote(x) if " " in x else x for x in a))
            sys.exit(1 if Hatali.hata else 0)
        else:
            print(f"Bozkurt Güvenlik Duvarı {SURUM}. Yardım: help")
            Ana().cmdloop()
    except (model.Hata, OSError) as e:
        print(f"% {e}", file=sys.stderr)
        sys.exit(1)


class Hatali(Ana):
    """Tek satırlık çağrıda hatayı çıkış koduna yansıtır."""
    hata = False

    def onecmd(self, s):
        p = s.split(" ", 1)
        s = " ".join([KISA.get(p[0], p[0])] + p[1:])
        try:
            return cmd.Cmd.onecmd(self, s)
        except (model.Hata, ValueError, IndexError, OSError) as e:
            Hatali.hata = True
            print(f"% {e}", file=sys.stderr)
