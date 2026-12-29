"""Kullanıcıyı tanır: Active Directory/LDAP ya da yerel hesap. IP -> kullanıcı eşlemesini nftables kümelerine yazar."""
import base64
import contextlib
import hashlib
import hmac
import json
import pathlib
import re
import secrets
import threading
import time
from . import depo, model, motor, render
from .model import liste

YEREL = motor.ETC / "kullanicilar.json"
DIZIN_KOK = motor.ETC / "dizin-kok.pem"
AD_UYE = "1.2.840.113556.1.4.1941"        # iç içe grupları da sayan AD arama kuralı
_kilit = threading.RLock()


# ---------- yerel hesaplar
def _ozet(parola, tuz):
    return base64.b64encode(hashlib.scrypt(parola.encode(), salt=base64.b64decode(tuz), n=16384, r=8, p=1, maxmem=64 * 1024 * 1024)).decode()


def yereller():
    try:
        return json.loads(YEREL.read_text())
    except FileNotFoundError:
        return {}


def yerel_yaz(ad, parola=None, gruplar=None, sil=False):
    model.sart(model.eslesir(model.KISI, ad), "Kullanıcı adı geçersiz")
    y, ad = yereller(), ad.lower()
    if sil:
        model.sart(y.pop(ad, None), f"Kullanıcı yok: {ad}")
    else:
        k = y.setdefault(ad, {"gruplar": []})
        if parola is not None:
            model.sart(len(parola) >= 8, "Parola en az 8 karakter olmalı")
            k["tuz"] = base64.b64encode(secrets.token_bytes(16)).decode()
            k["ozet"] = _ozet(parola, k["tuz"])
        model.sart("ozet" in k, "Yeni kullanıcı için parola gerekli")
        if gruplar is not None:
            for g in gruplar:
                model.sart(model.eslesir(model.KISI, g), f"Grup adı geçersiz: {g}")
            k["gruplar"] = gruplar
    motor.yaz(YEREL, json.dumps(y, ensure_ascii=False, indent=1), 0o600)


# ---------- dizin
def sade(ad):
    """KURUM\\ali, ali@kurum.lan -> ali"""
    ad = ad.strip().rsplit("\\", 1)[-1].split("@")[0].lower()
    return ad if model.eslesir(model.KISI, ad) else None


def _baglan(d, kim, parola):
    import ssl
    import ldap3
    tls = ldap3.Tls(validate=ssl.CERT_REQUIRED, version=ssl.PROTOCOL_TLS_CLIENT, ca_certs_file=str(DIZIN_KOK) if DIZIN_KOK.exists() else "/etc/ssl/certs/ca-certificates.crt")
    st = d.get("security") == "starttls"
    hata = ""
    for s in liste(d["servers"]):
        b = None
        try:
            b = ldap3.Connection(ldap3.Server(str(s), port=389 if st else 636, use_ssl=not st, tls=tls, connect_timeout=5, get_info=ldap3.NONE),
                                 user=kim, password=parola, receive_timeout=10, raise_exceptions=False, auto_referrals=False)
            b.open()
            if st and not b.start_tls():
                raise model.Hata("STARTTLS kurulamadı")
            return b if b.bind() else None        # None: ad ya da parola yanlış
        except Exception as e:                    # sunucu yok: sıradaki denenir
            hata = f"{s}: {str(e)[:200]}"
            with contextlib.suppress(Exception):
                b.unbind()
    raise model.Hata("Dizin sunucusuna bağlanılamadı. " + hata)


def dizin_bul(d, ad):
    """(DN, gruplar) ya da None"""
    from ldap3.utils.conv import escape_filter_chars as k
    b = _baglan(d, d["bind_user"], depo.gizli("ldap"))
    model.sart(b, "Dizin hesabının (bind_user) adı ya da parolası yanlış")
    try:
        ad_mi = d["type"] == "ad"
        # userAccountControl 2: kapatılmış hesap
        f = f"(&(objectCategory=person)(objectClass=user)(sAMAccountName={k(ad)})(!(userAccountControl:1.2.840.113556.1.4.803:=2)))" if ad_mi else f"(uid={k(ad)})"
        b.search(d["base"], f, attributes=["primaryGroupID", "objectSid"] if ad_mi else ["cn"], size_limit=2)
        s = [x for x in b.response or [] if x.get("type") == "searchResEntry"]
        if len(s) != 1:
            return None
        dn = s[0]["dn"]
        f = f"(&(objectClass=group)(member:{AD_UYE}:={k(dn)}))" if ad_mi else f"(|(member={k(dn)})(uniqueMember={k(dn)})(memberUid={k(ad)}))"
        b.search(d["base"], f, attributes=["cn"], size_limit=1000)
        g = [str(x["attributes"]["cn"][0] if isinstance(x["attributes"]["cn"], list) else x["attributes"]["cn"]) for x in b.response or [] if x.get("type") == "searchResEntry"]
        return dn, sorted(set(g))
    finally:
        b.unbind()


def dogrula(c, ad, parola):
    """Doğruysa (ad, gruplar), yanlışsa None"""
    ad = sade(ad)
    if not ad or not parola or len(parola) > 256:
        return None
    y = yereller().get(ad)
    if y:
        return (ad, y["gruplar"]) if hmac.compare_digest(_ozet(parola, y["tuz"]), y["ozet"]) else None
    d = c["users"].get("directory") or {}
    if not d:
        return None
    s = dizin_bul(d, ad)
    if not s:
        return None
    b = _baglan(d, s[0], parola)
    if not b:
        return None
    b.unbind()
    return ad, s[1]


def gruplar(c, ad):
    y = yereller().get(ad)
    if y:
        return y["gruplar"]
    d = c["users"].get("directory") or {}
    s = dizin_bul(d, ad) if d else None
    return s[1] if s else []


# ---------- oturumlar
def mac(ip):
    m = re.search(r"lladdr ([0-9a-f:]{17})", motor.calistir("ip", "-4", "neigh", "show", ip)[1])
    return m[1] if m else None


def _kumeler(m, kullanici, grup):
    u, g = m.kimlikler()
    gl = {x.lower() for x in grup}
    return ["oturumlu"] + [render.kume_adi("u", x) for x in u if x == kullanici] + [render.kume_adi("g", x) for x in g if x in gl]


def nft_doldur(m, oturumlar=None):
    """Kurallar yeniden yüklenince boşalan kümeleri doldurur."""
    if not m.portal():
        return
    s = {}
    for o in oturumlar if oturumlar is not None else depo.oturumlar():
        kalan = int(o["bit"] - time.time())
        if kalan > 0:
            for k in _kumeler(m, o["kullanici"], o["gruplar"]):
                s.setdefault(k, []).append(f"{o['ip']} timeout {kalan}s")
    if s:
        motor.calistir("nft", "-f", "-", giris="".join(f"add element inet bozkurt {k} {{ {', '.join(v)} }}\n" for k, v in s.items()))


def _nft_cikar(m, ip):
    u, g = m.kimlikler()
    # var olmayanı silmek hata verir; önce eklenir, aynı işlemde silinir
    motor.calistir("nft", "-f", "-", giris="".join(f"add element inet bozkurt {k} {{ {ip} }}\ndelete element inet bozkurt {k} {{ {ip} }}\n"
                                                      for k in ["oturumlu"] + [render.kume_adi("u", x) for x in u] + [render.kume_adi("g", x) for x in g]))


def ac(m, ip, kullanici, grup, kaynak, saat=None):
    with _kilit:
        simdi = time.time()
        bit = simdi + 3600 * (saat or m.c["users"].get("session_hours", 9))
        with depo.bag() as b:
            e = b.execute("SELECT * FROM oturum WHERE ip=?", (ip,)).fetchone()
            ayni = e and e["kullanici"] == kullanici and e["bit"] > simdi
            if e and not ayni:
                b.execute("INSERT INTO gecmis VALUES(?,?,?,?,?)", (ip, e["kullanici"], e["kaynak"], e["bas"], min(simdi, e["bit"])))
            b.execute("INSERT OR REPLACE INTO oturum VALUES(?,?,?,?,?,?,?)", (ip, kullanici, json.dumps(grup, ensure_ascii=False), kaynak, e["bas"] if ayni else simdi, bit, mac(ip)))
        _nft_cikar(m, ip)
        nft_doldur(m, [{"ip": ip, "kullanici": kullanici, "gruplar": grup, "bit": bit}])
        if e and not ayni:
            _kes(ip)
        if not ayni:
            motor.calistir("logger", "-t", "bozkurt", f"oturum açıldı kullanıcı={kullanici} ip={ip} kaynak={kaynak}")


def _kes(ip):
    motor.calistir("conntrack", "-D", "-s", ip)


def kapat(m, ip, neden="çıkış"):
    with _kilit:
        with depo.bag() as b:
            e = b.execute("SELECT * FROM oturum WHERE ip=?", (ip,)).fetchone()
            if not e:
                return False
            b.execute("INSERT INTO gecmis VALUES(?,?,?,?,?)", (ip, e["kullanici"], e["kaynak"], e["bas"], min(time.time(), e["bit"])))
            b.execute("DELETE FROM oturum WHERE ip=?", (ip,))
        _nft_cikar(m, ip)
        _kes(ip)
        motor.calistir("logger", "-t", "bozkurt", f"oturum kapandı kullanıcı={e['kullanici']} ip={ip} neden={neden}")
        return True


def bakim(m):
    """Süresi dolanları ve başka bir cihaza geçen adresleri kapatır."""
    kom = dict(re.findall(r"^([\d.]+) .*lladdr ([0-9a-f:]{17})", motor.calistir("ip", "-4", "neigh", "show")[1], re.M))
    for o in depo.sor("SELECT * FROM oturum"):
        if o["bit"] <= time.time():
            kapat(m, o["ip"], "süre doldu")
        elif o["mac"] and kom.get(o["ip"], o["mac"]) != o["mac"]:
            kapat(m, o["ip"], "adres başka cihaza geçti")
