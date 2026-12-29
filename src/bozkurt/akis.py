"""Tehdit listelerini indirir. Liste bozuk ya da boşsa eskisi yerinde kalır."""
import ipaddress as ip
import re
import subprocess
from . import model, motor

SINIR = 100 * 1024 * 1024


def indir(u):
    r = subprocess.run(["curl", "-fsSL", "--proto", "=https", "--proto-redir", "=https", "--max-time", "120", "--max-filesize", str(SINIR), u], capture_output=True)
    if r.returncode:
        print(f"UYARI indirilemedi: {u} ({r.stderr.decode(errors='replace').strip()[:150]})")
        return None
    return r.stdout.decode("utf-8", "replace")


def ip_ayikla(metin):
    c = set()
    for s in metin.splitlines():
        s = re.split(r"[;#\s]", s.strip(), maxsplit=1)[0]
        try:
            n = ip.IPv4Network(s, strict=False)
        except ValueError:
            continue
        # Zehirli bir liste iç ağı ya da interneti toptan kapatamasın
        if n.is_global and n.prefixlen >= 8 and not n.is_multicast:
            c.add(n)
    return c


def alan_ayikla(metin):
    alan, adr = set(), set()
    for s in metin.splitlines():
        s = s.strip().lower()
        if not s or s[0] in "#;!":
            continue
        tam = re.sub(r"^https?://", "", s)
        a, _, yol = tam.partition("/")
        a = a.split(":")[0]
        if re.fullmatch(r"[\d.]+", a):
            adr |= ip_ayikla(a)
        elif not yol and "." in a and model.eslesir(model.ALAN, a):
            alan.add(a)          # yalnız bir sayfası listelenen sitenin tamamı kapatılmaz
    return alan, adr


def guncelle():
    c = model.oku(motor.CALISAN.read_text())
    motor.AKIS.mkdir(parents=True, exist_ok=True)
    aglar, alanlar, tamam, alan_tamam = set(), set(), 0, 0
    motor.ALAN_DIZIN.mkdir(parents=True, exist_ok=True)
    korunan = {str(f["ip"]) for f in model.liste(c["dns_filter"].get("forwarders"))}
    tl, al = model.liste(c["threat"].get("feeds")), model.liste(c["dns_filter"].get("feeds"))
    for u in tl:
        t = indir(u)
        x = ip_ayikla(t) if t else set()
        tamam += bool(x)
        aglar |= x
    for u in al:
        t = indir(u)
        a, x = alan_ayikla(t) if t else (set(), set())
        alan_tamam += bool(a)
        tamam += bool(x)
        alanlar |= a
        aglar |= x
    aglar = {n for n in aglar if not any(ip.IPv4Address(k) in n for k in korunan)}
    if (tamam == len(tl) + len(al) or not (motor.AKIS / "tehdit.nft").exists()) and aglar:
        g = ",\n".join(map(str, ip.collapse_addresses(aglar)))
        s = f"flush set inet bozkurt tehdit\nadd element inet bozkurt tehdit {{\n{g}\n}}\n"
        y = motor.AKIS / "tehdit.nft"
        onceki = y.read_text() if y.exists() else None
        motor.yaz(y, s)
        kod, h = motor.calistir("nft", "-f", str(y), sure=120)
        if kod:
            print("HATA tehdit listesi yüklenemedi:", h[-300:])
            motor.yaz(y, onceki) if onceki else y.unlink()
        else:
            print(f"tehdit adresleri: {len(aglar)}")
    elif aglar:
        print("Bazı listeler alınamadı; önceki tehdit listesi korunuyor")
    if alan_tamam and alan_tamam == len(al):
        izin = {x.lower() for x in model.liste(c["dns_filter"].get("allowed"))}
        elle = {x.lower() for x in model.liste(c["dns_filter"].get("blocked"))}
        s = "".join(f'local-zone: "{a}." always_nxdomain\n' for a in sorted(alanlar - izin - elle) if not any(a.endswith("." + i) or i.endswith("." + a) for i in izin))
        y = motor.ALAN_DIZIN / "alan-liste.conf"
        onceki = y.read_text() if y.exists() else None
        motor.yaz(y, s, 0o644)
        kod, h = motor.calistir("unbound-checkconf")
        if kod:
            print("HATA alan listesi geçersiz:", h[-300:])
            motor.yaz(y, onceki, 0o644) if onceki else y.unlink()
        else:
            motor.calistir("systemctl", "try-reload-or-restart", "unbound")
            print(f"yasak alan adları: {len(alanlar)}")
