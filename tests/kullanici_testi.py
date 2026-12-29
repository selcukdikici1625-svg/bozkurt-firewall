#!/usr/bin/env python3
"""Kullanıcı girişi, grup kuralları, uyarı sayfası, bildirimler ve hat yedekleme testi.

Ağ ad alanlarında gerçek nftables kuralları, gerçek izci ve portal süreçleriyle çalışır; sistemin ağına ve
ayarlarına dokunmaz. root, openssl, curl, conntrack ve python3-cryptography ister."""
import json
import os
import pathlib
import socket
import subprocess
import sys
import tempfile
import time
K = pathlib.Path(__file__).resolve().parent.parent
T = pathlib.Path(sys.argv[2] if len(sys.argv) > 2 else tempfile.mkdtemp(prefix="bzk-"))
sys.path.insert(0, str(K / "src"))
from bozkurt import bildirim, depo, izci, kimlik, model, motor, portal, render

# Bütün yollar geçici dizine alınır
motor.ETC, motor.VAR, motor.CALISAN = T / "etc", T / "var", T / "etc/calisan.yaml"
depo.DB, kimlik.YEREL = T / "var/izleme.db", T / "etc/kullanicilar.json"
izci.CA, izci.CA_ANAHTAR, izci.SOKET = T / "etc/ca.crt", T / "etc/ca.key", T / "izci.sock"
portal.SOKET = str(izci.SOKET)
bildirim.NETGSM = "http://127.0.0.1:2580/"
F = "bzkk"

if len(sys.argv) > 1:       # alt süreçler, ad alanı içinde
    if sys.argv[1] == "izci":
        asil = izci.izle
        izci.izle = lambda y, i: asil(str(T / pathlib.Path(y).name), i)
        izci.dongu = (lambda d: lambda sn, *i: d(min(sn, 2), *i))(izci.dongu)
        izci.main()
    elif sys.argv[1] == "portal":
        portal.main()
    elif sys.argv[1] == "smtp":
        s = socket.create_server(("127.0.0.1", 2525))
        while True:
            c, _ = s.accept()
            f = c.makefile("rwb")
            y = lambda x: (f.write(x + b"\r\n"), f.flush())
            y(b"220 test")
            while l := f.readline():
                k = l[:4].upper()
                if k == b"DATA":
                    y(b"354 ok")
                    with open(T / "posta", "ab") as p:
                        while (l := f.readline()) not in (b".\r\n", b""):
                            p.write(l)
                y(b"221 bye" if k == b"QUIT" else b"250 ok")
    elif sys.argv[1] == "sms":
        import http.server

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                with open(T / "sms", "ab") as p:
                    p.write(self.headers["Authorization"].encode() + b" " + self.rfile.read(int(self.headers["Content-Length"])) + b"\n")
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"code":"00","jobid":"1"}')
        http.server.HTTPServer(("127.0.0.1", 2580), H).serve_forever()
    sys.exit()

AG = {"wan0": ("inet1", "203.0.113.2/29", "203.0.113.1/29"), "wan1": ("inet2", "198.51.100.2/29", "198.51.100.1/29"),
      "vlan11": ("kul", "10.10.0.1/22", "10.10.0.50/22"), "vlan50": ("sun", "10.50.0.1/24", "10.50.0.10/24")}
SUREC, hata = [], 0


# Test ağı dışarıya kapalıdır; makinedeki vekil sunucu ayarı burada geçersizdir
ORTAM = {x: y for x, y in os.environ.items() if not x.lower().endswith("_proxy")}


def k(*a, ok=True):
    r = subprocess.run(a, capture_output=True, text=True, env=ORTAM)
    if ok and r.returncode:
        raise SystemExit(f"{' '.join(a)}: {r.stderr}")
    return r


def ns(n, *a, **o):
    return k("ip", "netns", "exec", n, *a, **o)


def curl(*a, ad=None, son="-w\n%{http_code} %{redirect_url}"):
    h = ["--resolve", f"{ad}:80:10.255.255.1", "--resolve", f"{ad}:443:10.255.255.1"] if ad else []
    return ns("kul", "curl", "-s", "--max-time", "6", "--cacert", str(izci.CA), *h, son, *a, ok=False).stdout


def bak(ad, sonuc):
    global hata
    hata += not sonuc
    print(f"{'GECTI ' if sonuc else 'KALDI '} {ad}", flush=True)


def bekle(f, sn=15):
    son = time.time() + sn
    while time.time() < son:
        if f():
            return True
        time.sleep(0.3)
    return False


def acik(hedef, port, n="kul"):
    return ns(n, "timeout", "4", "bash", "-c", f"exec 3<>/dev/tcp/{hedef}/{port} && head -c1 <&3", ok=False).stdout == "x"


def temizle():
    for p in SUREC:
        p.kill()
    for n in [F] + [u[0] for u in AG.values()]:
        k("ip", "netns", "del", n, ok=False)


c = model.oku(f"""
system: {{hostname: test-fw, domain: kurum.lan}}
zones: {{dis: {{external: true}}, personel: {{services: [dns, ping]}}, sunucu: {{services: [ssh]}}}}
interfaces:
  - {{name: hat1, device: wan0, zone: dis, address: 203.0.113.2/29, gateway: 203.0.113.1, check: [203.0.113.1]}}
  - {{name: hat2, device: wan1, zone: dis, address: 198.51.100.2/29, gateway: 198.51.100.1, check: [198.51.100.1]}}
  - {{name: personel, device: vlan11, zone: personel, address: 10.10.0.1/22}}
  - {{name: sunucu, device: vlan50, zone: sunucu, address: 10.50.0.1/24}}
rules:
  - {{id: 5, name: Stajyer yasagi, from: personel, to: sunucu, groups: [Stajyer], action: reject, alert: true}}
  - {{id: 10, name: Muhasebe, from: personel, to: sunucu, service: mssql, groups: [Muhasebe], action: permit}}
  - {{id: 20, name: Web, from: personel, to: dis, service: web, action: permit}}
nat: {{masquerade: [personel]}}
dns_filter: {{blocked: [kumar.example], allowed: [iyi.kumar.example]}}
users:
  enabled: true
  login_zones: [personel]
  agents: [10.50.0.10]
  monitoring: {{enabled: true}}
  warning: {{enabled: true}}
alerts:
  email: {{server: 127.0.0.1, port: 2525, security: none, from: fw@kurum.lan, to: [yonetici@kurum.lan]}}
  sms: {{provider: netgsm, username: kul, header: KURUM, to: ["5321234567"]}}
  events: {{ihlal: [panel, email, sms]}}
""")
m = model.Model(c)
temizle()
try:
    for d in ("etc", "var"):
        (T / d).mkdir()
    motor.CALISAN.write_text(model.yaz(c))
    kimlik.yerel_yaz("ayse", "Parola-ayse", ["Muhasebe"])
    kimlik.yerel_yaz("can", "Parola-can1", ["Stajyer"])
    depo.gizli_yaz("sms", "gizli-sms")
    depo.gizli_yaz("agent", "a" * 40)
    for f in ("eve.json", "dns.log", "duvar.log", "yonetim.log"):
        (T / f).touch()
    for n in [F] + [u[0] for u in AG.values()]:
        k("ip", "netns", "add", n)
        ns(n, "ip", "link", "set", "lo", "up")
    for a, (n, fw, uc) in AG.items():
        k("ip", "link", "add", a, "netns", F, "type", "veth", "peer", "name", "eth0", "netns", n)
        for x, y, z in ((F, a, fw), (n, "eth0", uc)):
            ns(x, "ip", "addr", "add", z, "dev", y)
            ns(x, "ip", "link", "set", y, "up")
        if n in ("kul", "sun"):
            ns(n, "ip", "route", "add", "default", "via", fw.split("/")[0])
        else:
            ns(n, "ip", "addr", "add", "192.0.2.9/32", "dev", "lo")
    ns(F, "ip", "addr", "add", "10.255.255.1/32", "dev", "lo")
    ns(F, "ip", "route", "add", "default", "via", "203.0.113.1", "dev", "wan0", "metric", "100")
    ns(F, "ip", "route", "add", "default", "via", "198.51.100.1", "dev", "wan1", "metric", "200")
    ns(F, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    (T / "k.nft").write_text(render.nftables(m))
    ns(F, "nft", "-f", str(T / "k.nft"))
    dinle = "import socket,sys,threading\ndef d(p):\n s=socket.create_server(('',p),backlog=99)\n while 1:\n  c,_=s.accept();c.sendall(b'x');c.close()\nfor p in sys.argv[1:]: threading.Thread(target=d,args=(int(p),)).start()"
    for n, p in (("inet1", ["443"]), ("inet2", ["443"]), ("sun", ["1433", "3389"])):
        SUREC.append(subprocess.Popen(["ip", "netns", "exec", n, "python3", "-c", dinle, *p]))
    gunluk = open(T / "cikti", "w")
    for s in ("smtp", "sms", "izci", "portal"):
        SUREC.append(subprocess.Popen(["ip", "netns", "exec", F, "python3", __file__, s, str(T)], stdout=gunluk, stderr=gunluk, env=ORTAM))
    P = "giris.kurum.lan"
    bak("servisler açıldı", bekle(lambda: "Ağ girişi" in curl(f"https://{P}/", ad=P), 25))

    # ---- giriş
    bak("girişsiz http, giriş sayfasına yönlenir", curl("http://192.0.2.9/").strip().endswith(f"302 https://{P}/"))
    bak("girişsiz https kapalı", not acik("192.0.2.9", 443))
    bak("parola şifresiz sayfada istenmez", "302" in curl(f"http://{P}/", ad=P))
    bak("yanlış parola reddedilir", "yanlış" in curl(f"https://{P}/giris", "-d", "ad=ayse&parola=x", ad=P))
    bak("başka siteden gönderilen form reddedilir", "\n403" in curl(f"https://{P}/giris", "-H", "Origin: https://kotu.example", "-d", "ad=ayse&parola=Parola-ayse", ad=P))
    bak("doğru parola kabul edilir", "\n303" in curl(f"https://{P}/giris", "-d", "ad=KURUM%5CAyse&parola=Parola-ayse", ad=P))
    bak("giriş sonrası internet açılır", acik("192.0.2.9", 443))
    bak("Muhasebe grubu SQL sunucusuna ulaşır", acik("10.50.0.10", 1433))
    bak("izin dışı port kapalı", not acik("10.50.0.10", 3389))
    ns(F, "nft", "-f", str(T / "k.nft"))
    ns(F, "python3", "-c", f"import sys;sys.path.insert(0,{str(K / 'src')!r});from bozkurt import depo,kimlik,model,motor;import pathlib;depo.DB=pathlib.Path({str(depo.DB)!r});kimlik.nft_doldur(model.Model(model.oku(open({str(motor.CALISAN)!r}).read())))")
    bak("kurallar yeniden yüklenince oturum sürer", acik("192.0.2.9", 443))

    # ---- uyarı sayfası
    s = curl("https://www.kumar.example/oyun", "-H", "Accept: text/html", ad="www.kumar.example")
    bak("yasak sitede uyarı sayfası çıkar (geçerli sertifikayla)", "idari işlem" in s and 'class="unlem"' in s and "ayse" in s and "\n403" in s)
    bak("uyarıdaki ünlem yanıp söner", "animation:yan" in s)
    bak("gömülü içerik ihlal sayılmaz", "unlem" not in curl("https://www.kumar.example/x.png", "-H", "Sec-Fetch-Dest: image", ad="www.kumar.example"))
    bak("yasak olmayan ad için sertifika üretilmez", ns("kul", "curl", "-s", "--max-time", "5", "--cacert", str(izci.CA), "--resolve", "banka.example:443:10.255.255.1", "https://banka.example/", ok=False).returncode in (35, 60))
    u = json.loads(curl(f"https://{P}/api/uyari", ad=P, son="-s"))
    bak("istemci programı uyarıyı alır", [x["hedef"] for x in u["uyarilar"]] == ["kumar.example"] and u["kullanici"] == "ayse")
    curl(f"https://{P}/onayla", "-X", "POST", "-d", "", ad=P)
    bak("'Okudum' kaydedilir", depo.sor("SELECT onay FROM ihlal")[0]["onay"] and not json.loads(curl(f"https://{P}/api/uyari", ad=P, son="-s"))["uyarilar"])
    posta = lambda: (T / "posta").read_bytes() if (T / "posta").exists() else b""
    bak("yöneticiye e-posta gider", bekle(lambda: b"To: yonetici@kurum.lan" in posta()))
    bak("yöneticiye SMS gider", bekle(lambda: (T / "sms").exists() and '"no": "5321234567"' in (T / "sms").read_text() and "kumar.example" in (T / "sms").read_text()))

    # ---- kayıtlardan istatistik ve ihlal
    def ekle(d, s):
        with open(T / d, "a") as f:
            f.write(s + "\n")
    for ad in ("www.haber.com.tr", "cdn.haber.com.tr", "mail.ornek.com"):
        ekle("eve.json", json.dumps({"event_type": "tls", "src_ip": "10.10.0.50", "tls": {"sni": ad}}, separators=(",", ":")))
    ekle("eve.json", '{"event_type":"http","src_ip":"10.10.0.50","http":{"hostname":"10.50.0.10"}}')
    ekle("eve.json", '{"event_type":"tls", bozuk')
    bak("site istatistiği kullanıcıyla yazılır", bekle(lambda: {x["alan"]: x["adet"] for x in depo.rapor(1, "ayse")["siteler"]} == {"haber.com.tr": 2, "ornek.com": 1}))
    ekle("dns.log", "x unbound: [1:0] info: kumar.example. redirect 10.10.0.77@5353 a.kumar.example. A IN")
    ekle("dns.log", "x unbound: [1:0] info: zararli.example. always_nxdomain 10.10.0.77@5353 zararli.example. A IN")
    bak("DNS sorgusu ayrı işaretlenir (sayfa açılmadı)", bekle(lambda: depo.sor("SELECT * FROM ihlal WHERE ip='10.10.0.77' AND sayfa=0 AND kullanici='(10.10.0.77)'")))
    bak("zararlı ad güvenlik uyarısı olur", bekle(lambda: depo.sor("SELECT * FROM bildirim WHERE tur='saldiri' AND baslik LIKE '%zararli.example%'")))
    ekle("duvar.log", "x kernel: BZK-K5-REJECT IN=vlan11 OUT=vlan50 SRC=10.10.0.50 DST=10.50.0.10 LEN=60 PROTO=TCP SPT=4 DPT=1433 X")
    bak("yasak alana erişim ihlal olur", bekle(lambda: depo.sor("SELECT * FROM ihlal WHERE tur='kural' AND hedef='Stajyer yasagi (10.50.0.10:1433)'")))
    for i in range(5):
        ekle("yonetim.log", f"x sshd[1]: Failed password for invalid user root from 10.10.0.9 port {i} ssh2")
    bak("5 başarısız SSH girişi bildirilir", bekle(lambda: depo.sor("SELECT * FROM bildirim WHERE tur='giris'")))
    n = len(depo.sor("SELECT * FROM bildirim"))
    for i in range(20):
        ekle("dns.log", "x unbound: [1:0] info: kumar.example. redirect 10.10.0.77@5353 a.kumar.example. A IN")
    time.sleep(2)
    bak("yinelenen olay uyarı yağmuruna dönmez", len(depo.sor("SELECT * FROM bildirim")) == n and depo.sor("SELECT adet FROM ihlal WHERE ip='10.10.0.77'")[0]["adet"] >= 20)

    # ---- çıkış, başka kullanıcı, etki alanı bildirimi
    curl(f"https://{P}/cikis", "-X", "POST", "-d", "", ad=P)
    bak("çıkış yapınca internet kapanır", not acik("192.0.2.9", 443))
    curl(f"https://{P}/giris", "-d", "ad=can&parola=Parola-can1", ad=P)
    bak("Stajyer internete çıkar ama sunucuya giremez", acik("192.0.2.9", 443) and not acik("10.50.0.10", 1433))
    curl(f"https://{P}/cikis", "-X", "POST", "-d", "", ad=P)
    ajan = lambda a: ns("sun", "curl", "-s", "--cacert", str(izci.CA), "--resolve", f"{P}:443:10.255.255.1", "-H", f"X-Bozkurt-Anahtar: {a}", "-d", json.dumps([{"kullanici": "KURUM\\ayse", "ip": "10.10.0.50"}, {"kullanici": "PC01$", "ip": "10.10.0.51"}]), f"https://{P}/api/oturum", ok=False).stdout
    bak("yanlış anahtarlı oturum bildirimi reddedilir", "yetkisiz" in ajan("yanlis") and not acik("192.0.2.9", 443))
    bak("etki alanı oturumu parola sormadan tanınır", json.loads(ajan("a" * 40)) == {"islenen": 1} and acik("192.0.2.9", 443) and acik("10.50.0.10", 1433))
    for _ in range(11):
        s = curl(f"https://{P}/giris", "-d", "ad=ayse&parola=x", ad=P)
    bak("parola denemesi sınırlanır", "Çok sayıda" in s)

    # ---- hat yedekleme
    yol = lambda: json.loads(ns(F, "ip", "-j", "route", "get", "192.0.2.9").stdout)[0]["dev"]
    bak("trafik birinci hattan çıkar", yol() == "wan0")
    ns("inet1", "ip", "link", "set", "eth0", "down")
    bak("birinci hat kesilince ikinciye geçer", bekle(lambda: yol() == "wan1", 60) and acik("192.0.2.9", 443))
    bak("hat kesintisi bildirilir", bool(depo.sor("SELECT * FROM bildirim WHERE tur='hat' AND baslik LIKE '%KES%'")))
    ns("inet1", "ip", "link", "set", "eth0", "up")
    bak("hat düzelince geri döner", bekle(lambda: yol() == "wan0", 60))
finally:
    temizle()
    if hata and (T / "cikti").exists():
        print((T / "cikti").read_text()[-3000:])
print("SONUÇ:", "hepsi geçti" if not hata else f"{hata} test kaldı", T)
sys.exit(bool(hata))
