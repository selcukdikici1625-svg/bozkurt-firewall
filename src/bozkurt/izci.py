"""Kök yetkili arka plan servisi: kayıtları izler, kullanıcıyla eşler, istatistik ve ihlal üretir, hatları denetler,
giriş sayfasının (yetkisiz çalışır) isteklerini yerel soketten yanıtlar."""
import datetime
import grp
import hmac
import ipaddress
import json
import os
import pathlib

import re
import shutil
import socket
import socketserver
import struct
import threading
import time
from . import bildirim, damga, depo, kimlik, model, motor, render
from .model import liste

SOKET = pathlib.Path("/run/bozkurt/izci.sock")
CA_ANAHTAR, CA = motor.ETC / "uyari-ca.key", motor.ETC / "uyari-ca.crt"
IKINCIL = {"com", "gov", "org", "net", "edu", "k12", "bel", "pol", "tsk", "av", "dr", "gen", "web", "info", "biz", "tv", "name", "co", "ac"}
UYARI = {"title": "Yasak alana erişim denemesi",
         "message": "Bu adrese erişim kurum politikası gereği yasaktır. Denemeniz kullanıcı adınız, tarih ve saat ile kayıt altına alınmıştır. "
                    "Yinelenmesi hâlinde hakkınızda idari işlem yapılabilir.",
         "contact": "Bir yanlışlık olduğunu düşünüyorsanız bilgi işlem birimine başvurun."}
_ayar = {"z": None, "m": None}
_kilit = threading.RLock()
_ip_kul, _ziyaret, _ihlal, _deneme, _sertifika = {}, {}, {}, {}, {}


def M():
    """Çalışan ayar; dosya değişince yeniden okunur"""
    with _kilit:
        z = motor.CALISAN.stat().st_mtime_ns
        if z != _ayar["z"]:
            _ayar.update(m=model.Model(model.oku(motor.CALISAN.read_text())), z=z)
        return _ayar["m"]


def kok_alan(a):
    p = a.lower().rstrip(".").split(".")
    return ".".join(p[-3:] if len(p) > 2 and len(p[-1]) == 2 and p[-2] in IKINCIL else p[-2:])


def altinda(ad, l):
    ad = "." + ad.lower().rstrip(".")
    return next((x for x in l if ad.endswith("." + str(x).lower())), None)


def yasakli(m, ad):
    if altinda(ad, liste(m.c["dns_filter"].get("allowed"))):
        return None
    return altinda(ad, liste(m.c["dns_filter"].get("blocked")) + liste(m.c["ips"].get("block_domains")))


def kim(ip):
    return _ip_kul.get(ip) or f"({ip})"


def oturum_yenile():
    global _ip_kul
    _ip_kul = {o["ip"]: o["kullanici"] for o in depo.oturumlar()}


# ---------- istatistik ve ihlal
def ziyaret(ip, alan):
    alan = alan.split(":")[0]
    if re.fullmatch(r"[\d.]+", alan):       # adıyla değil adresiyle açılan sunucu
        if ip_ic(alan):
            return
        a = alan
    else:
        a = kok_alan(alan)
    if not model.eslesir(model.ALAN, a) or "." not in a:
        return
    with _kilit:
        k = (time.strftime("%Y-%m-%d"), kim(ip), ip, a)
        v = _ziyaret.setdefault(k, [0, time.time(), 0])
        v[0] += 1
        v[2] = time.time()


def ziyaret_yaz():
    global _ziyaret
    with _kilit:
        z, _ziyaret = _ziyaret, {}
    if z:
        with depo.bag() as b:
            b.executemany("INSERT INTO ziyaret VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE SET adet=adet+excluded.adet, son=excluded.son", [(*k, *v) for k, v in z.items()])


def ihlal(ip, tur, hedef, sayfa=False):
    """Aynı kişi, aynı hedef 10 dakika içinde tek kayıttır; yalnız sayısı artar."""
    if not ip_ic(ip):
        return
    k, simdi = (ip, kim(ip), tur, hedef), time.time()
    with _kilit, depo.bag() as b:
        e = _ihlal.get(k)
        if e and simdi - e[1] < 600:
            b.execute("UPDATE ihlal SET adet=adet+1, sayfa=MAX(sayfa,?) WHERE id=?", (int(sayfa), e[0]))
            ilk_sayfa = sayfa and not e[2]
            _ihlal[k] = (e[0], e[1], e[2] or sayfa)
            if not ilk_sayfa:
                return
        else:
            no = b.execute("INSERT INTO ihlal(zaman,kullanici,ip,tur,hedef,adet,sayfa) VALUES(?,?,?,?,?,1,?)", (simdi, kim(ip), ip, tur, hedef, int(sayfa))).lastrowid
            _ihlal[k] = (no, simdi, sayfa)
        for x in [x for x, v in _ihlal.items() if simdi - v[1] > 600]:
            del _ihlal[x]
    ad = {"site": "yasak siteye", "kural": "yasak alana"}[tur]
    nasil = "Uyarı sayfası kullanıcıya gösterildi." if sayfa else "Bağlantı engellendi." if tur == "kural" else \
            "Site adı sorgulandı. Sorgu, sayfaya gömülü bir içerikten de kaynaklanabilir; tek başına kullanıcının siteyi açtığını göstermez."
    # sorgu ile gerçek ziyaret ayrı uyarılır
    bildirim.uyar("ihlal", f"{kim(ip)} {ad} erişmek istedi: {hedef}", f"Kullanıcı: {kim(ip)}\nAdres: {ip}\nHedef: {hedef}\n{nasil}", "kritik" if sayfa else "uyari", (kim(ip), hedef, sayfa))


def ip_ic(ip):
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


# ---------- kayıt izleme
def izle(yol, isle):
    """tail -F: dosya döndürülünce yenisine geçer"""
    f, ino, ilk = None, None, True
    while True:
        try:
            if f is None:
                f = open(yol, "rb")
                ino = os.fstat(f.fileno()).st_ino
                if ilk:
                    f.seek(0, 2)
            ilk = False
            s = f.readline()
            if s.endswith(b"\n"):
                try:
                    isle(s.decode("utf-8", "replace"))
                except Exception as e:         # tek bozuk satır izlemeyi durdurmasın
                    print("satır işlenemedi:", type(e).__name__, e, flush=True)
                continue
            if s:
                f.seek(-len(s), 1)
            try:
                st = os.stat(yol)
                if st.st_ino != ino or st.st_size < f.tell():
                    f.close()
                    f = None
                    continue
            except FileNotFoundError:
                pass
        except FileNotFoundError:
            ilk = False
        time.sleep(0.5)


def eve(s):
    if '"event_type":"tls"' in s or '"event_type":"http"' in s:
        if not (M().c["users"].get("monitoring") or {}).get("enabled"):
            return
        e = json.loads(s)
        ad = (e.get("tls") or {}).get("sni") or (e.get("http") or {}).get("hostname")
        if ad and ip_ic(e["src_ip"]):
            ziyaret(e["src_ip"], ad)
    elif '"event_type":"alert"' in s:
        e = json.loads(s)
        a, ip = e["alert"], e["src_ip"]
        imza = a.get("signature", "")
        if imza.startswith("BOZKURT yasak "):
            ihlal(ip if ip_ic(ip) else e["dest_ip"], "site", imza.split()[-1])
        elif a.get("action") == "blocked":
            bildirim.uyar("saldiri", f"Saldırı engellendi: {imza}", f"Kaynak: {ip} {kim(ip) if ip_ic(ip) else ''}\nHedef: {e.get('dest_ip')}:{e.get('dest_port', '')}\nSınıf: {a.get('category')}", "kritik", (ip, a.get("signature_id")))


def dns(s):
    m = re.search(r"info: (\S+)\. (?:redirect|always_nxdomain) ([\d.]+)@\d+ (\S+)\. (?:A|AAAA|HTTPS) IN", s)
    if not m:
        return
    y = yasakli(M(), m[3])
    if y:
        ihlal(m[2], "site", y)
    elif m[3].lower() != M().portal_adi().lower():     # tehdit akışından gelen ad
        bildirim.uyar("saldiri", f"Zararlı alan adı engellendi: {m[3]}", f"Cihaz: {m[2]} ({kim(m[2])})\nTehdit listesindeki bir ada bağlanmak istedi. Cihazda zararlı yazılım olabilir.", "kritik", (m[2], m[1]))


def duvar(s):
    m = re.search(r"BZK-K(\d+)-(DENY|REJECT) .*?SRC=([\d.]+) DST=([\d.]+)(?:.*? PROTO=(\w+))?(?:.*? DPT=(\d+))?", s)
    if m:
        r = next((r for r in M().c["rules"] if r["id"] == int(m[1])), None)
        if r and r.get("alert"):
            ihlal(m[3], "kural", f"{r.get('name') or 'kural ' + m[1]} ({m[4]}{':' + m[6] if m[6] else ''})")


def yonetim(s):
    m = re.search(r"commit kullanıcı=(\S+)", s)
    if m:
        bildirim.uyar("ayar", f"Ayar değişti ({m[1]})", s.strip()[-300:], "bilgi", time.time())
    m = re.search(r"Failed password for (?:invalid user )?(\S+) from ([\d.]+)", s)
    if m:
        t = [x for x in _deneme.get(("ssh", m[2]), []) if time.time() - x < 600] + [time.time()]
        _deneme[("ssh", m[2])] = t
        if len(t) == 5:
            bildirim.uyar("giris", f"Yönetim ekranında 5 başarısız giriş: {m[2]}", f"Denenen son ad: {m[1]}\nKaynak: {m[2]} ({kim(m[2])})", "kritik", m[2])


# ---------- düzenli denetimler
_hat, _servis = {}, {}


def hatlar():
    """Hatları yoklar; birden çok hat varsa çalışmayanın önceliğini düşürür."""
    m = M()
    ds = m.arayuzler(True)
    for i in ds:
        a, onc = m.aygit(i), render.hat_onceligi(m, i)
        ok = any(motor.calistir("ping", "-n", "-c", "1", "-W", "2", "-I", a, str(h), sure=5)[0] == 0 for h in liste(i.get("check")) or ["9.9.9.9", "1.1.1.1"])
        h = _hat.setdefault(i["name"], {"calisiyor": True, "sayac": 0})
        h["sayac"] = 0 if ok == h["calisiyor"] else h["sayac"] + 1
        h.update(aygit=a, son=time.time())
        if h["sayac"] >= 3:
            h.update(calisiyor=ok, sayac=0)
            bildirim.uyar("hat", f"İnternet hattı {'geri geldi' if ok else 'KESİLDİ'}: {i['name']}", f"Hat: {i['name']} ({a})\n" + ("" if ok or len(ds) < 2 else "Trafik diğer hatta geçiriliyor."), "bilgi" if ok else "kritik", (i["name"], ok, time.time()))
        if len(ds) > 1:
            try:
                y = json.loads(motor.calistir("ip", "-j", "-4", "route", "show", "default", "dev", a)[1] or "[]")
            except ValueError:
                continue
            olmali = onc if h["calisiyor"] else onc + 10000
            for r in y:
                if r.get("metric") in (onc, onc + 10000) and r["metric"] != olmali and r.get("gateway"):
                    motor.calistir("ip", "route", "replace", "default", "via", r["gateway"], "dev", a, "metric", str(olmali))
                    motor.calistir("ip", "route", "del", "default", "via", r["gateway"], "dev", a, "metric", str(r["metric"]))
                    if not h["calisiyor"]:      # eski hattın adresine çevrilmiş oturumlar yeni hatta yaşayamaz
                        for x in re.findall(r"inet ([\d.]+)", motor.calistir("ip", "-4", "addr", "show", "dev", a)[1]):
                            motor.calistir("conntrack", "-D", "--reply-dst", x)
    motor.yaz(motor.VAR / "hatlar.json", json.dumps(_hat), 0o600)


def saglik():
    for s, ad in {**motor.SERVIS, "bozkurt-portal": "Giriş ve uyarı sayfası"}.items():
        d = (motor.calistir("systemctl", "is-active", s)[1] or "?").splitlines()[0]
        if d == "failed" and _servis.get(s) != "failed":
            bildirim.uyar("servis", f"Servis durdu: {ad}", motor.calistir("journalctl", "-u", s, "-n", "8", "--no-pager", "-o", "cat")[1][-1200:], "kritik", s)
        _servis[s] = d
    n, u = (int(motor._oku("/proc/sys/net/netfilter/nf_conntrack_" + x)) for x in ("count", "max"))
    if u and n > 0.85 * u:
        bildirim.uyar("kaynak", f"Oturum tablosu %{100 * n // u} dolu", f"{n} / {u}", "kritik", "conntrack")
    d = shutil.disk_usage("/var/log")
    if d.used > 0.85 * d.total:
        bildirim.uyar("kaynak", f"Disk %{100 * d.used // d.total} dolu", "Kayıt diski doluyor. 5651 kayıtları yazılamayabilir.", "kritik", "disk")
    h = damga.durum_oku().get("hata")
    if h:
        bildirim.uyar("damga", "Zaman damgası alınamadı", h, "uyari", h)


def vpn():
    """Uzak erişim VPN'ine bağlı kullanıcılar da tanınır"""
    m = M()
    if not (m.c["vpn"].get("remote_access") or {}).get("enabled") or not m.c["users"].get("enabled"):
        return
    try:
        y = json.loads(motor.calistir("occtl", "--json", "show", "users")[1])
    except ValueError:
        return
    bagli = {x["IPv4"]: kimlik.sade(x.get("Username", "")) for x in y if x.get("IPv4") and x.get("State") == "connected"}
    var = {o["ip"]: o for o in depo.oturumlar() if o["kaynak"] == "vpn"}
    for ip, k in bagli.items():
        if k and (ip not in var or var[ip]["kullanici"] != k):
            kimlik.ac(m, ip, k, kimlik.gruplar(m.c, k), "vpn", 24)
    for ip in set(var) - set(bagli):
        kimlik.kapat(m, ip, "VPN kapandı")


def dongu(sn, *isler):
    while True:
        for f in isler:
            try:
                f()
            except Exception as e:
                print(f"{f.__name__}: {type(e).__name__}: {e}", flush=True)
        time.sleep(sn)


def grup_yenile():
    """Dizinde grubu değişen ya da hesabı kapatılan kullanıcı saatte bir yeniden değerlendirilir"""
    m = M()
    if not (m.c["users"].get("directory") or {}):
        return
    bilinen = {}
    for o in depo.oturumlar():
        k = o["kullanici"]
        if k in kimlik.yereller():
            continue
        if k not in bilinen:
            bilinen[k] = kimlik.dizin_bul(m.c["users"]["directory"], k)
        if bilinen[k] is None:
            kimlik.kapat(m, o["ip"], "hesap dizinde yok ya da kapalı")
        elif bilinen[k][1] != o["gruplar"]:
            kimlik.ac(m, o["ip"], k, bilinen[k][1], o["kaynak"], max(0.1, (o["bit"] - time.time()) / 3600))


# ---------- uyarı sayfası sertifikaları
def _imzala(ad, ca=None, anahtar=None):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization as sr
    from cryptography.hazmat.primitives.asymmetric import ec
    k = ec.generate_private_key(ec.SECP256R1())
    n = datetime.datetime.now(datetime.timezone.utc)
    ozne = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, ad[:64])])
    b = (x509.CertificateBuilder().subject_name(ozne).issuer_name(ca.subject if ca else ozne).public_key(k.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(n - datetime.timedelta(days=1)).not_valid_after(n + datetime.timedelta(days=30 if ca else 3650))
         .add_extension(x509.BasicConstraints(ca=not ca, path_length=None if ca else 0), critical=True))
    if ca:
        b = b.add_extension(x509.SubjectAlternativeName([x509.DNSName(ad)]), critical=False).add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False) \
             .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca.public_key()), critical=False)
    else:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True).add_extension(x509.SubjectKeyIdentifier.from_public_key(k.public_key()), critical=False)
    s = b.sign(anahtar or k, hashes.SHA256())
    return s.public_bytes(sr.Encoding.PEM).decode(), k.private_bytes(sr.Encoding.PEM, sr.PrivateFormat.PKCS8, sr.NoEncryption()).decode()


def ca_hazirla():
    if not CA_ANAHTAR.exists():
        s, k = _imzala(f"Bozkurt Uyari Sayfasi CA {socket.gethostname()}")
        motor.yaz(CA_ANAHTAR, k, 0o600)
        motor.yaz(CA, s, 0o644)


def sertifika(ad):
    """Yalnız yasaklı siteler ve portal adı için imzalar; başka hiçbir ad için sertifika üretilmez."""
    m, ad = M(), str(ad).lower().rstrip(".")
    model.sart(model.eslesir(model.ALAN, ad) and (ad == m.portal_adi().lower() or yasakli(m, ad)), "bu ad için sertifika verilmez")
    with _kilit:
        e = _sertifika.get(ad)
        if e and time.time() - e[0] < 20 * 86400:
            return e[1]
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import load_pem_private_key
        ca = x509.load_pem_x509_certificate(CA.read_bytes())
        s, k = _imzala(ad, ca, load_pem_private_key(CA_ANAHTAR.read_bytes(), None))
        if len(_sertifika) > 2000:
            _sertifika.clear()
        _sertifika[ad] = (time.time(), s + CA.read_text() + k)
        return _sertifika[ad][1]


# ---------- giriş sayfasının istekleri
def _sinir(k, n, sn):
    t = [x for x in _deneme.get(k, []) if time.time() - x < sn]
    _deneme[k] = t
    return len(t) >= n


def i_durum(ip, ad=""):
    m = M()
    u = m.c["users"]
    bolge = m.hedef_bolge(ipaddress.IPv4Address(ip))
    y = yasakli(m, ad) if ad and model.eslesir(model.ALAN, ad) else None
    return {"kullanici": _ip_kul.get(ip), "yasak": y, "portal": m.portal_adi(), "kurum": m.c["system"]["hostname"], "giris": bool(u.get("enabled")) and bolge in liste(u.get("login_zones")),
            "uyari": {k: (u.get("warning") or {}).get(k) or v for k, v in UYARI.items()}}


def i_giris(ip, ad, parola):
    m = M()
    if not m.c["users"].get("enabled"):
        return {"hata": "Kullanıcı girişi kapalı"}
    k = kimlik.sade(str(ad)) or "?"
    if _sinir(("ip", ip), 10, 300) or _sinir(("ad", k), 10, 300):
        return {"hata": "Çok sayıda başarısız deneme. 5 dakika sonra yeniden deneyin."}
    try:
        s = kimlik.dogrula(m.c, str(ad), str(parola))
    except model.Hata as e:
        bildirim.uyar("servis", "Dizin sunucusuna ulaşılamıyor", str(e), "kritik", "ldap")
        return {"hata": "Giriş sunucusuna şu an ulaşılamıyor. Bilgi işlem birimine haber verin."}
    if not s:
        for x in (("ip", ip), ("ad", k)):
            _deneme.setdefault(x, []).append(time.time())
        motor.calistir("logger", "-t", "bozkurt", f"giriş sayfasında başarısız deneme ad={k} ip={ip}")
        return {"hata": "Kullanıcı adı ya da parola yanlış"}
    kimlik.ac(m, ip, *s, "portal")
    oturum_yenile()
    return {"kullanici": s[0]}


def i_cikis(ip):
    kimlik.kapat(M(), ip)
    oturum_yenile()
    return {}


def i_ziyaret(ip, ad):
    y = yasakli(M(), str(ad))
    if y:
        ihlal(ip, "site", y, sayfa=True)
    return {}


def i_uyari(ip):
    """İstemci programı için: bu adresin onaylanmamış son uyarıları"""
    m = M()
    s = depo.sor("SELECT id, zaman, tur, hedef FROM ihlal WHERE ip=? AND kullanici=? AND onay IS NULL AND zaman>? AND (sayfa=1 OR tur='kural') ORDER BY id DESC LIMIT 5", ip, kim(ip), time.time() - 3600)
    return {"uyarilar": s, "kullanici": kim(ip), **{k: (m.c["users"].get("warning") or {}).get(k) or v for k, v in UYARI.items()}}


def i_onayla(ip):
    with depo.bag() as b:
        b.execute("UPDATE ihlal SET onay=? WHERE ip=? AND kullanici=? AND onay IS NULL", (time.time(), ip, kim(ip)))
    return {}


def i_ajan(ip, anahtar, olaylar):
    """Etki alanı denetleyicisinden gelen oturum açma bildirimleri"""
    m = M()
    g = depo.gizli("agent", False)
    if ip not in map(str, liste(m.c["users"].get("agents"))) or not g or not hmac.compare_digest(str(anahtar).encode(), g.encode()):
        return {"hata": "yetkisiz"}
    n, onb = 0, {}
    for o in olaylar[:500]:
        ad, adr = str(o.get("kullanici", "")), str(o.get("ip", ""))
        k = kimlik.sade(ad)
        try:
            z = m.hedef_bolge(ipaddress.IPv4Address(adr))
        except ValueError:
            continue
        if not k or k.endswith("$") or m.dis_mi(z) or ad.rstrip().endswith("$"):
            continue
        if k not in onb:
            onb[k] = kimlik.gruplar(m.c, k)
        kimlik.ac(m, adr, k, onb[k], "etki-alani")
        n += 1
    oturum_yenile()
    return {"islenen": n}


ISTEK = {"durum": i_durum, "giris": i_giris, "cikis": i_cikis, "ziyaret": i_ziyaret, "uyari": i_uyari, "onayla": i_onayla, "ajan": i_ajan,
         "sertifika": lambda ad: {"pem": sertifika(ad)}, "ca": lambda: {"pem": CA.read_text()}}
def i_kapat(ip):
    s = kimlik.kapat(M(), ip, "yönetici")
    oturum_yenile()
    return {"tamam": s}


KOK_ISTEK = {"kapat": i_kapat,
             "yenile": lambda: oturum_yenile() or {}, "sinama": lambda: {"tamam": bildirim.uyar("servis", "Sınama uyarısı", "Bu bir denemedir.", "bilgi", time.time())}}


class Soket(socketserver.StreamRequestHandler):
    timeout = 60

    def handle(self):
        uid = struct.unpack("3i", self.request.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        try:
            g = json.loads(self.rfile.readline(1_000_000))
            f = ISTEK.get(g["is"]) or (KOK_ISTEK.get(g["is"]) if uid == 0 else None)
            y = f(**g.get("arg", {})) if f else {"hata": "bilinmeyen istek"}
        except model.Hata as e:
            y = {"hata": str(e)}
        except Exception as e:
            print("istek:", type(e).__name__, e, flush=True)
            y = {"hata": "iç hata"}
        self.wfile.write(json.dumps(y, ensure_ascii=False).encode() + b"\n")


class Sunucu(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True
    request_queue_size = 256


def iste(is_, _soket=None, **arg):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(60)
        s.connect(str(_soket or SOKET))
        s.sendall(json.dumps({"is": is_, "arg": arg}).encode() + b"\n")
        with s.makefile() as f:
            return json.loads(f.readline())


def main():
    os.umask(0o077)
    ca_hazirla()
    kimlik.bakim(M())
    kimlik.nft_doldur(M())
    oturum_yenile()
    SOKET.parent.mkdir(exist_ok=True)
    SOKET.unlink(missing_ok=True)
    s = Sunucu(str(SOKET), Soket)
    try:
        g = grp.getgrnam("bozkurt-portal").gr_gid
        os.chown(SOKET.parent, 0, g), os.chmod(SOKET.parent, 0o750), os.chown(SOKET, 0, g), os.chmod(SOKET, 0o660)
    except KeyError:
        pass
    L = "/var/log/bozkurt/"
    for f, a in ((izle, ("/var/log/suricata/eve.json", eve)), (izle, (L + "dns.log", dns)), (izle, (L + "duvar.log", duvar)), (izle, (L + "yonetim.log", yonetim)),
                 (bildirim.isci, ()), (dongu, (5, ziyaret_yaz)), (dongu, (10, hatlar)), (dongu, (20, lambda: kimlik.bakim(M()), vpn, oturum_yenile)), (dongu, (30, saglik)),
                 (dongu, (3600, grup_yenile, lambda: depo.temizle((M().c["users"].get("monitoring") or {}).get("retention_days", 90))))):
        threading.Thread(target=f, args=a, daemon=True).start()
    s.serve_forever()


if __name__ == "__main__":
    main()
