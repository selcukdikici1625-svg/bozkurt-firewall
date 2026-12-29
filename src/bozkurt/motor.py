"""Aday yapılandırma, denetim, uygulama ve geri alma."""
import datetime
import difflib
import fcntl
import json
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import time
from . import SURUM, model, render

ETC = pathlib.Path("/etc/bozkurt")
CALISAN, ADAY = ETC / "calisan.yaml", ETC / "aday.yaml"
VAR = pathlib.Path("/var/lib/bozkurt")
GECMIS, AKIS = VAR / "gecmis", VAR / "feeds"
BEKLEYEN = VAR / "onay-bekliyor"
ALAN_DIZIN = pathlib.Path("/etc/unbound/bozkurt")      # AppArmor, unbound'a yalnız /etc/unbound altını okutur
SERVIS = {"frr": "FRR yönlendirme", "unbound": "DNS", "kea-dhcp4-server": "DHCP", "strongswan": "IPsec VPN", "ocserv": "Uzak erişim VPN",
          "suricata": "IPS", "keepalived": "Yedeklilik (VRRP)", "conntrackd": "Oturum eşleme", "ulogd2": "Oturum kaydı", "chrony": "Saat", "bozkurt-netflow": "NetFlow", "snmpd": "SNMP", "bozkurt-izci": "Kullanıcı izleme ve uyarı"}


def calistir(*k, giris=None, sure=60):
    try:
        r = subprocess.run(k, input=giris, text=True, capture_output=True, timeout=sure)
        return r.returncode, (r.stdout + r.stderr).strip()
    except FileNotFoundError:
        return 127, f"{k[0]} kurulu değil"
    except subprocess.TimeoutExpired:
        return 124, f"{k[0]} {sure} sn içinde bitmedi"


def yaz(yol, icerik, izin=0o600):
    yol = pathlib.Path(yol)
    yol.parent.mkdir(parents=True, exist_ok=True)
    fd, g = tempfile.mkstemp(dir=yol.parent, prefix="." + yol.name)
    try:
        with os.fdopen(fd, "w") as f:
            f.write(icerik)
        os.chmod(g, izin)
        try:                       # paketlerin belirlediği sahipliği koru
            st = yol.stat()
            os.chown(g, st.st_uid, st.st_gid)
        except FileNotFoundError:
            pass
        os.replace(g, yol)
    except BaseException:
        os.path.exists(g) and os.unlink(g)
        raise


class Kilit:
    def __init__(self, ad="kilit"):
        self.yol = VAR / ad

    def __enter__(self):
        VAR.mkdir(parents=True, exist_ok=True)
        self.f = open(self.yol, "w")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise model.Hata("Başka bir uygulama işlemi sürüyor")

    def __exit__(self, *a):
        self.f.close()


def aday_metni():
    return (ADAY if ADAY.exists() else CALISAN).read_text()


def aday_yaz(metin):
    model.Model(model.oku(metin))
    yaz(ADAY, metin)


def fark():
    a, b = (model.yaz(model.oku(x)).splitlines() for x in (CALISAN.read_text(), aday_metni()))     # biçim ve açıklama farkı sayılmaz
    return "\n".join(difflib.unified_diff(a, b, "çalışan", "aday", lineterm="", n=1))


def denetle(dosyalar, tam=True):
    """Üretilen dosyaları asıl programların kendi denetleyicileriyle sınar."""
    ALAN_DIZIN.mkdir(parents=True, exist_ok=True)
    ALAN_DIZIN.chmod(0o755)
    (ALAN_DIZIN / "alan-bos.conf").touch()
    (ALAN_DIZIN / "alan-bos.conf").chmod(0o644)
    hata = []
    with tempfile.TemporaryDirectory(prefix="bozkurt-") as t:
        t = pathlib.Path(t)
        os.chmod(t, 0o755)

        def dene(yol, ad, *k):
            if yol in dosyalar and shutil.which(k[0]):
                g = t / pathlib.Path(yol).name
                g.write_text(dosyalar[yol][0])
                kod, c = calistir(*[str(g) if x == "@" else x for x in k])
                if ad == "keepalived" and "doesn't exist" in c:      # yeni VLAN henüz yok; bu bir hata değil
                    c = "\n".join(x for x in c.splitlines() if "doesn't exist" not in x and "Non-existent interface" not in x)
                    kod = bool(c.strip())
                if kod:
                    hata.append(f"{ad}: {c[-900:]}")
        G = "/etc/bozkurt/uretilen/"
        dene(G + "bozkurt.nft", "nftables", "nft", "-c", "-f", "@")
        dene(G + "acil.nft", "nftables (acil)", "nft", "-c", "-f", "@")
        if tam:
            dene("/etc/frr/frr.conf", "FRR", "vtysh", "--dryrun", "-f", "@")
            dene("/etc/unbound/unbound.conf.d/bozkurt.conf", "unbound", "unbound-checkconf", "@")
            dene("/etc/keepalived/keepalived.conf", "keepalived", "keepalived", "-t", "-f", "@")
            dene("/etc/chrony/chrony.conf", "chrony", "chronyd", "-p", "-f", "@")
            dene("/etc/ocserv/ocserv.conf", "ocserv", "ocserv", "-t", "-c", "@")
            # Kea, AppArmor yüzünden yalnız kendi dizinini okuyabilir
            if "/etc/kea/kea-dhcp4.conf" in dosyalar and shutil.which("kea-dhcp4") and json.loads(dosyalar["/etc/kea/kea-dhcp4.conf"][0])["Dhcp4"]["subnet4"]:
                g = pathlib.Path("/etc/kea/.bozkurt-dene.conf")
                k = json.loads(dosyalar["/etc/kea/kea-dhcp4.conf"][0])
                k["Dhcp4"]["interfaces-config"]["interfaces"] = []
                for x in k["Dhcp4"]["subnet4"]:      # yeni VLAN henüz yok; Kea olmayan arayüzü reddeder
                    x.pop("interface")
                g.write_text(json.dumps(k))
                g.chmod(0o644)
                kod, c = calistir("kea-dhcp4", "-t", str(g))
                g.unlink()
                if kod:
                    hata.append(f"Kea: {c[-900:]}")
    if hata:
        raise model.Hata("Denetim başarısız, hiçbir şey değiştirilmedi:\n" + "\n".join(hata))


def _servisler(m, degisen, onyukleme=False):
    """Yalnız yapılandırması değişen servisleri yeniler."""
    c, uyari = m.c, []
    v, ha = c["vpn"], bool(m.ha())
    acik = {"frr": bool(c["routing"].get("ospf") or c["routing"].get("bgp")), "unbound": True,
            "kea-dhcp4-server": any(i.get("dhcp") for i in m.arayuzler()), "strongswan": bool(v.get("sites")),
            "ocserv": bool((v.get("remote_access") or {}).get("enabled")), "suricata": bool(c["ips"].get("enabled")),
            "keepalived": ha, "conntrackd": ha, "bozkurt-netflow": bool(c["logging"].get("netflow_collector")), "bozkurt-izci": True, "bozkurt-portal": bool(m.portal()), "chrony": True, "rsyslog": True}
    dosya = {"frr": ("/etc/frr/",), "unbound": ("/etc/unbound/",), "kea-dhcp4-server": ("/etc/kea/",), "strongswan": ("/etc/swanctl/",),
             "ocserv": ("/etc/ocserv/",), "suricata": ("suricata.env", "bozkurt.rules"), "keepalived": ("/etc/keepalived/",),
             "conntrackd": ("/etc/conntrackd/",), "bozkurt-netflow": ("netflow.env",), "chrony": ("/etc/chrony/",), "rsyslog": ("/etc/rsyslog.d/",), "bozkurt-izci": (), "bozkurt-portal": ()}
    for s, a in acik.items():
        if s == "kea-dhcp4-server" and ha and a:
            calistir("systemctl", "disable", s)     # DHCP'yi ha-durum.sh yalnız etkin düğümde çalıştırır
            if not onyukleme and any("/etc/kea/" in d for d in degisen):
                calistir("systemctl", "try-restart", s)
            continue
        if a != (calistir("systemctl", "is-enabled", "-q", s)[0] == 0):
            calistir("systemctl", "enable" if a else "disable", s)
        if onyukleme:
            continue
        if not a:
            calistir("systemctl", "stop", s)
        elif any(p in d for d in degisen for p in dosya[s]) or calistir("systemctl", "is-active", "-q", s)[0]:
            kendi = [d for d in degisen if any(p in d for p in dosya[s])]
            yumusak = {"strongswan": True, "ocserv": True, "keepalived": True, "frr": "/etc/frr/daemons" not in kendi,
                       "suricata": not any("suricata.env" in d for d in kendi)}.get(s, False)     # tüneller ve oturumlar kopmasın
            kod, cik = calistir("systemctl", "reload-or-restart" if yumusak else "restart", s, sure=120)
            if kod:
                uyari.append(f"{s} başlatılamadı: {cik[-300:]}")
    return uyari


def uygula(metin, onyukleme=False):
    """Metni denetler, dosyaları yazar, yükler. Sorun olursa eski dosyaları geri koyar."""
    from . import kimlik
    m = model.Model(model.oku(metin))
    dosyalar = render.hepsi(m)
    denetle(dosyalar)
    eski, degisen = {}, []
    # Artık üretilmeyen ağ dosyaları silinmeli
    fazla = [str(p) for p in pathlib.Path("/etc/systemd/network").glob("*-bozkurt-*") if str(p) not in dosyalar]
    for y in list(dosyalar) + fazla:
        p = pathlib.Path(y)
        eski[y] = (p.read_text(), p.stat().st_mode & 0o777) if p.exists() else None
    try:
        for y, (x, izin) in dosyalar.items():
            if eski[y] is None or eski[y][0] != x:
                yaz(y, x, izin)
                degisen.append(y)
        for y in fazla:
            os.unlink(y)
            degisen.append(y)
        if not onyukleme:
            kod, c = calistir("nft", "-f", "/etc/bozkurt/uretilen/bozkurt.nft")
            if kod:
                raise model.Hata("nftables yüklenemedi: " + c)
    except BaseException:
        for y, e in eski.items():
            if e is None:
                pathlib.Path(y).unlink(missing_ok=True)
            else:
                yaz(y, *e)
        raise
    uyari = []
    if not onyukleme:
        kimlik.nft_doldur(m)
        if (AKIS / "tehdit.nft").exists():
            calistir("nft", "-f", str(AKIS / "tehdit.nft"))
        if any("/etc/systemd/network/" in d for d in degisen):
            for n in [d for d in degisen if d.endswith(".netdev") and d not in dosyalar]:
                ad = pathlib.Path(n).stem.replace("10-bozkurt-", "")
                calistir("ip", "link", "del", ad)
            calistir("networkctl", "reload")
            for i in m.c["interfaces"]:
                calistir("networkctl", "reconfigure", m.aygit(i))
            son = time.time() + 10           # DHCP ve DNS'ten önce yeni VLAN'lar oluşsun
            while time.time() < son and not all(pathlib.Path("/sys/class/net", m.aygit(i)).exists() for i in m.c["interfaces"]):
                time.sleep(0.2)
        calistir("hostnamectl", "set-hostname", m.c["system"]["hostname"])
        calistir("/etc/bozkurt/uretilen/qos.sh")
    uyari += _servisler(m, degisen, onyukleme)
    return uyari


def _sakla(metin):
    GECMIS.mkdir(parents=True, exist_ok=True)
    os.chmod(GECMIS, 0o700)
    ad = datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
    yaz(GECMIS / f"{ad}.yaml", metin)
    for p in sorted(GECMIS.glob("*.yaml"))[:-50]:
        p.unlink()


def commit(dakika=0):
    with Kilit():
        if BEKLEYEN.exists():
            raise model.Hata("Onay bekleyen bir değişiklik var: önce 'confirm' ya da 'rollback'")
        yeni, eski = aday_metni(), CALISAN.read_text()
        if dakika:
            # Zamanlayıcı kuralları yüklemeden ÖNCE kurulur; bağlantı kopsa bile geri dönülür
            yaz(BEKLEYEN, eski)
            kod, c = calistir("systemd-run", "--unit=bozkurt-geri-al", "--collect", "--timer-property=AccuracySec=1s", f"--on-active={dakika}min", "/usr/local/sbin/bozkurt", "auto-rollback")
            if kod:
                BEKLEYEN.unlink()
                raise model.Hata("Geri alma zamanlayıcısı kurulamadı, değişiklik uygulanmadı: " + c)
        try:
            uyari = uygula(yeni)
        except BaseException:
            _bekleyen_sil()
            raise
        _sakla(eski)
        yaz(CALISAN, yeni)
        ADAY.unlink(missing_ok=True)
        calistir("logger", "-t", "bozkurt", f"commit kullanıcı={os.environ.get('SUDO_USER', 'root')} onay={dakika}dk")
        return uyari


def _bekleyen_sil():
    BEKLEYEN.unlink(missing_ok=True)
    calistir("systemctl", "stop", "bozkurt-geri-al.timer")


def confirm():
    with Kilit():
        if not BEKLEYEN.exists():
            raise model.Hata("Onay bekleyen değişiklik yok")
        _bekleyen_sil()


def geri_al(otomatik=False):
    with Kilit():
        if BEKLEYEN.exists():
            metin = BEKLEYEN.read_text()
        elif otomatik:
            return []
        else:
            g = sorted(GECMIS.glob("*.yaml"))
            if not g:
                raise model.Hata("Geçmişte kayıt yok")
            metin = g[-1].read_text()
        # Önce kurallar: yönetici dışarıda kaldıysa denetimler bitmeden bağlantı geri gelsin
        from . import kimlik
        m = model.Model(model.oku(metin))
        calistir("nft", "-f", "-", giris=render.nftables(m))
        kimlik.nft_doldur(m)
        uyari = uygula(metin)
        if BEKLEYEN.exists():
            BEKLEYEN.unlink()
            if not otomatik:
                calistir("systemctl", "stop", "bozkurt-geri-al.timer")
        else:
            g[-1].unlink()
        yaz(CALISAN, metin)
        ADAY.unlink(missing_ok=True)
        calistir("logger", "-t", "bozkurt", "geri alındı" + (" (süre doldu)" if otomatik else ""))
        return uyari


def sayaclar():
    """Kural açıklaması -> [paket, bayt]"""
    kod, c = calistir("nft", "-j", "list", "table", "inet", "bozkurt")
    s = {}
    if kod:
        return s
    for x in json.loads(c)["nftables"]:
        r = x.get("rule")
        if r and r.get("comment"):
            for e in r["expr"]:
                if isinstance(e, dict) and isinstance(e.get("counter"), dict):
                    a = s.setdefault(r["comment"], [0, 0])
                    a[0] += e["counter"]["packets"]
                    a[1] += e["counter"]["bytes"]
    return s


def _oku(p, v="0"):
    try:
        return pathlib.Path(p).read_text().strip()
    except OSError:
        return v


def ips_alarmlari(n=20):
    p = pathlib.Path("/var/log/suricata/eve.json")
    if not p.exists():
        return []
    with p.open("rb") as f:
        f.seek(max(0, p.stat().st_size - 4_000_000))
        satir = f.read().decode("utf-8", "replace").splitlines()
    c = []
    for s in reversed(satir):
        if '"event_type":"alert"' not in s:
            continue
        try:
            e = json.loads(s)
        except ValueError:
            continue
        c.append({"zaman": e.get("timestamp", "")[:19], "kaynak": e.get("src_ip"), "hedef": f"{e.get('dest_ip')}:{e.get('dest_port', '')}",
                  "imza": e["alert"].get("signature"), "islem": e["alert"].get("action")})
        if len(c) >= n:
            break
    return c


def durum():
    from . import damga, depo
    ot = depo.oturumlar()
    hat = json.loads(_oku(VAR / "hatlar.json", "{}") or "{}")
    m = model.Model(model.oku(CALISAN.read_text()))
    mem = dict(re.findall(r"^(\w+):\s+(\d+)", _oku("/proc/meminfo", ""), re.M))
    s = sayaclar()
    N = "/proc/sys/net/netfilter/nf_conntrack_"
    return {"surum": SURUM, "ad": m.c["system"]["hostname"], "calisma": int(float(_oku("/proc/uptime", "0").split()[0])),
            "oturum": int(_oku(N + "count")), "oturum_ust": int(_oku(N + "max")), "yuk": os.getloadavg()[0], "cekirdek": os.cpu_count(),
            "bellek": round(100 * (1 - int(mem.get("MemAvailable", 0)) / max(1, int(mem.get("MemTotal", 1))))),
            "arayuzler": [{"ad": i["name"], "aygit": m.aygit(i), "bolge": i["zone"], "adres": i["address"],
                           "durum": _oku(f"/sys/class/net/{m.aygit(i)}/operstate", "yok"),
                           "rx": int(_oku(f"/sys/class/net/{m.aygit(i)}/statistics/rx_bytes")), "tx": int(_oku(f"/sys/class/net/{m.aygit(i)}/statistics/tx_bytes"))} for i in m.arayuzler()],
            "servisler": [{"ad": a, "durum": (calistir("systemctl", "is-active", k)[1] or "bilinmiyor").splitlines()[0]} for k, a in SERVIS.items()],
            "kurallar": [{"id": r["id"], "ad": r.get("name", ""), "islem": r["action"], "kapali": bool(r.get("disabled")), "paket": s.get(f"kural:{r['id']}", [0, 0])[0]} for r in m.c["rules"]],
            "koruma": {k: v[0] for k, v in s.items() if not k.startswith(("kural:", "pf:"))},
            "alarmlar": ips_alarmlari(), "damga": damga.ozet(), "oturumlar": ot, "kullanici": len({o["kullanici"] for o in ot}), "hatlar": hat, "onay_bekliyor": BEKLEYEN.exists(), "aday_var": ADAY.exists()}
