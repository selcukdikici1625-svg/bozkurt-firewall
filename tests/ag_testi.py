#!/usr/bin/env python3
"""Gerçek çekirdekte trafik testi (root ister, sistemin ağına dokunmaz).

Ağ ad alanlarında sahte internet, personel, misafir, sunucu ve yönetim uçları kurar, üretilen
nftables kurallarını yükler, gerçek TCP/ICMP bağlantısı dener ve sonucu hem beklenenle hem de
packet-tracer'ın tahminiyle karşılaştırır.
"""
import pathlib, subprocess, sys, time
K = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(K / "src"))
from bozkurt import model, render

F = "bzkfw"
UC = {"wan0": ("inet", "203.0.113.2/29", "203.0.113.1/29"), "mgmt0": ("yon", "10.99.0.1/24", "10.99.0.50/24"),
      "vlan11": ("per", "10.10.0.1/22", "10.10.0.50/22"), "vlan12": ("per2", "10.10.4.1/22", "10.10.4.50/22"),
      "vlan30": ("mis", "10.30.0.1/21", "10.30.0.50/21"), "vlan50": ("sun", "10.50.0.1/24", "10.50.0.10/24")}

def k(*a, ok=True):
    r = subprocess.run(a, capture_output=True, text=True)
    if ok and r.returncode:
        sys.exit(f"{' '.join(a)}: {r.stderr}")
    return r
def ns(n, *a, **o): return k("ip", "netns", "exec", n, *a, **o)
def temizle():
    for p in SUREC: p.kill()
    for n in [F] + [u[0] for u in UC.values()]: k("ip", "netns", "del", n, ok=False)
SUREC = []

s = (K / "config/varsayilan.yaml").read_text()
for a, b in (("@HOSTNAME@", "test"), ("@IPS@", "false"), ("@KUYRUK@", "1"), ("@ARAYUZLER@",
    "  - {name: wan, device: wan0, zone: dis, address: 203.0.113.2/29, gateway: 203.0.113.1}\n  - {name: lan, device: lan0}\n"
    "  - {name: yonetim, device: mgmt0, zone: yonetim, address: 10.99.0.1/24}")):
    s = s.replace(a, b)
c = model.oku(s)
c["nat"]["port_forwards"] = [{"name": "web", "service": "https", "to": "10.50.0.10", "to_port": 8443}]
c["threat"]["max_connections_per_host"] = 40
m = model.Model(c)
temizle()
hata = 0
try:
    for n in [F] + [u[0] for u in UC.values()]:
        k("ip", "netns", "add", n); ns(n, "ip", "link", "set", "lo", "up")
    for a, (n, fw, uc) in UC.items():
        k("ip", "link", "add", a, "netns", F, "type", "veth", "peer", "name", "eth0", "netns", n)
        ns(F, "ip", "addr", "add", fw, "dev", a); ns(F, "ip", "link", "set", a, "up")
        ns(n, "ip", "addr", "add", uc, "dev", "eth0"); ns(n, "ip", "link", "set", "eth0", "up")
        if n != "inet": ns(n, "ip", "route", "add", "default", "via", fw.split("/")[0])
    # internet ucunun arkasında 198.51.100.9 (sıradan) ve 192.0.2.66 (tehdit listesinde)
    for x in ("198.51.100.9/32", "192.0.2.66/32"): ns("inet", "ip", "addr", "add", x, "dev", "lo")
    ns(F, "ip", "route", "add", "default", "via", "203.0.113.1"); ns(F, "sysctl", "-qw", "net.ipv4.ip_forward=1")
    (y := pathlib.Path("/tmp/bzk-test.nft")).write_text(render.nftables(m)); ns(F, "nft", "-f", str(y))
    ns(F, "nft", "add", "element", "inet", "bozkurt", "tehdit", "{ 192.0.2.66 }")
    dinle = ("import socket,threading,sys,time\ndef d(p):\n s=socket.socket();s.setsockopt(1,2,1);s.bind(('0.0.0.0',p));s.listen(200)\n"
             " while 1:\n  c,a=s.accept();c.sendall(a[0].encode()+b'\\n');T.append(c)\nT=[]\nfor p in map(int,sys.argv[1:]): threading.Thread(target=d,args=(p,)).start()")
    for n, pr in (("inet", "80 443 25 53 22"), ("sun", "443 8443 22 3306"), ("per2", "445"), (F, "22 9090 53")):
        SUREC.append(subprocess.Popen(["ip", "netns", "exec", n, "python3", "-c", dinle, *pr.split()], start_new_session=True))
    time.sleep(1)
    baglan = "import socket,sys\ns=socket.create_connection((sys.argv[1],int(sys.argv[2])),1.2)\ns.settimeout(1.2);print(s.recv(99).decode().strip())"

    def dene(ad, uc, bolge, hedef, port, bekle, gorunen=None):
        global hata
        kay = next(u[2] for u in UC.values() if u[0] == uc).split("/")[0]
        if port: r = ns(uc, "python3", "-c", baglan, hedef, str(port), ok=False)
        else: r = ns(uc, "ping", "-c1", "-W1", hedef, ok=False)
        gecti = r.returncode == 0
        tahmin = m.izle(bolge, "tcp" if port else "icmp", kay, hedef, port or 0)[0] == "permit"
        tamam = gecti == bekle and (hedef == "192.0.2.66" or tahmin == bekle) and (gorunen is None or r.stdout.strip() == gorunen)
        hata += not tamam
        print(f"{'GECTI ' if tamam else 'KALDI '} {ad:<52} {'izin' if gecti else 'ret'}")
    dene("personel -> internet https (NAT adresiyle)", "per", "personel", "198.51.100.9", 443, True, "203.0.113.2")
    dene("personel -> internet ping", "per", "personel", "198.51.100.9", 0, True)
    dene("personel -> internet smtp", "per", "personel", "198.51.100.9", 25, False)
    dene("personel -> dış DNS", "per", "personel", "198.51.100.9", 53, False)
    dene("personel -> internet ssh (örtük ret)", "per", "personel", "198.51.100.9", 22, False)
    dene("personel -> sunucu https", "per", "personel", "10.50.0.10", 443, True, "10.10.0.50")
    dene("personel -> sunucu ssh", "per", "personel", "10.50.0.10", 22, False)
    dene("personel VLAN 11 -> VLAN 12 dosya paylaşımı", "per", "personel", "10.10.4.50", 445, False)
    dene("personel -> duvar ssh", "per", "personel", "10.10.0.1", 22, False)
    dene("personel -> duvarın yönetim adresi panel", "per", "personel", "10.99.0.1", 9090, False)
    dene("personel -> duvar DNS", "per", "personel", "10.10.0.1", 53, True)
    dene("misafir -> internet https", "mis", "misafir", "198.51.100.9", 443, True, "203.0.113.2")
    dene("misafir -> sunucu https", "mis", "misafir", "10.50.0.10", 443, False)
    dene("misafir -> duvar ssh", "mis", "misafir", "10.30.0.1", 22, False)
    dene("yönetim -> duvar ssh", "yon", "yonetim", "10.99.0.1", 22, True)
    dene("yönetim -> duvar panel", "yon", "yonetim", "10.99.0.1", 9090, True)
    dene("yönetim -> sunucu ssh", "yon", "yonetim", "10.50.0.10", 22, True)
    dene("internet -> duvar ssh", "inet", "dis", "203.0.113.2", 22, False)
    dene("internet -> duvar panel", "inet", "dis", "203.0.113.2", 9090, False)
    dene("internet -> yönlendirilen https (443->8443)", "inet", "dis", "203.0.113.2", 443, True, "203.0.113.1")
    ns("inet", "ip", "route", "add", "10.0.0.0/8", "via", "203.0.113.2")
    dene("internet -> sunucu iç adresine doğrudan", "inet", "dis", "10.50.0.10", 22, False)
    dene("personel -> tehdit listesindeki adres", "per", "personel", "192.0.2.66", 443, False)
    # sahte kaynak: personel ucu sunucu ağından gelmiş gibi yapar
    ns("per", "ip", "addr", "add", "10.50.0.77/32", "dev", "lo")
    r = ns("per", "ping", "-c1", "-W1", "-I", "10.50.0.77", "198.51.100.9", ok=False); t = r.returncode != 0
    n = ns(F, "nft", "list", "chain", "inet", "bozkurt", "koruma").stdout
    t &= any("sahte-kaynak" in x and "packets 0 " not in x for x in n.splitlines())
    hata += not t; print(f"{'GECTI ' if t else 'KALDI '} sahte kaynak adresi düşürülüyor")
    # tek uçtan bağlantı sınırı (test için 40)
    cok = "import socket\nL=[];n=0\nfor i in range(60):\n try: L.append(socket.create_connection(('198.51.100.9',443),.2));n+=1\n except OSError: pass\nprint(n)"
    n = int(ns("per2", "python3", "-c", cok).stdout); t = 38 <= n <= 41
    hata += not t; print(f"{'GECTI ' if t else 'KALDI '} bağlantı sınırı 40: 60 denemenin {n} tanesi açıldı")
    # ssh kaba kuvvet
    n = sum(ns("yon", "python3", "-c", baglan, "10.99.0.1", "22", ok=False).returncode == 0 for _ in range(16)); t = n < 16
    hata += not t; print(f"{'GECTI ' if t else 'KALDI '} ssh deneme sınırı: art arda 16 bağlantının {n} tanesi açıldı")
finally:
    temizle()
print("SONUÇ:", "hepsi geçti" if not hata else f"{hata} test kaldı"); sys.exit(bool(hata))
