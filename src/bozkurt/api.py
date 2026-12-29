"""Web panelinin kullandığı JSON arayüzü: bozkurt api <işlem>. Girdi stdin'den JSON, çıktı stdout'a JSON."""
import datetime
import json
import os
import pathlib
import re
import time
from . import analiz, depo, izci, kimlik, model, motor
from .model import liste


def _aday():
    return model.oku(motor.aday_metni())


def _yaz(c):
    motor.aday_yaz(model.yaz(c))
    return {"tamam": True}


def _bulgular(c):
    m = model.Model(c)
    return analiz.analiz(m, motor.sayaclar() if c == model.oku(motor.CALISAN.read_text()) else None, float(motor._oku("/proc/uptime", "0").split()[0]))


def ayar(_):
    c = _aday()
    kartlar = sorted(p.name for p in pathlib.Path("/sys/class/net").glob("*") if (p / "device").exists())
    return {"ayar": c, "aday": motor.ADAY.exists(), "fark": motor.fark() if motor.ADAY.exists() else "", "kartlar": kartlar, "servisler": sorted(model.SERVISLER), "yerel_servisler": sorted(model.YEREL),
            "bulgular": _bulgular(c), "ornekler": analiz.ornekler(), "olaylar": model.OLAYLAR, "gizli": {k: depo.gizli(k, False) is not None for k in depo.GIZLI},
            "yerel_kullanicilar": {k: v["gruplar"] for k, v in kimlik.yereller().items()}, "sayac": {r["id"]: motor.sayaclar().get(f"kural:{r['id']}", [0])[0] for r in c["rules"]}}


def kaydet(g):
    return _yaz(model.oku(json.dumps(g["ayar"])))


def ornek(g):
    c = _aday()
    no = analiz.ornek_ekle(c, g["id"])
    _yaz(c)
    return {"no": no}


def sina(g):
    m = model.Model(_aday())
    k = g.get("kullanici") or None
    grup = kimlik.gruplar(m.c, k.lower()) if k and not g.get("grup") else liste(g.get("grup"))
    s, a = m.izle(g["bolge"], g["proto"], g["kaynak"], g["hedef"], int(g.get("port") or 0), datetime.datetime.now(), k, grup)
    return {"karar": s, "adimlar": a, "gruplar": grup}


def rapor(g):
    k = g.get("kullanici")
    if k:       # kimin kime baktığı kayda geçer
        motor.calistir("logger", "-t", "bozkurt", f"kullanıcı raporu görüntülendi: {str(k)[:64]!r} görüntüleyen={os.environ.get('SUDO_USER') or os.environ.get('USER', 'root')}")
    m = model.Model(model.oku(motor.CALISAN.read_text()))
    return {**depo.rapor(int(g.get("gun", 7)), k), "acik": bool((m.c["users"].get("monitoring") or {}).get("enabled")), "ips": bool(m.c["ips"].get("enabled")), "oturum": depo.oturumlar()}


def bildirimler(g):
    if g.get("okundu"):
        with depo.bag() as b:
            b.execute("UPDATE bildirim SET okundu=1 WHERE id<=?", (int(g["okundu"]),))
    return {"liste": depo.sor("SELECT * FROM bildirim ORDER BY id DESC LIMIT 200"), "okunmamis": depo.sor("SELECT COUNT(*) n FROM bildirim WHERE okundu=0")[0]["n"]}


def gizli(g):
    depo.gizli_yaz(g["ad"], g["deger"])
    return {"tamam": True}


def kullanici(g):
    kimlik.yerel_yaz(g["ad"], g.get("parola") or None, g.get("gruplar"), g.get("sil", False))
    return {"tamam": True}


def oturum_kapat(g):
    return izci.iste("kapat", ip=str(model.adres4(g["ip"], "ip")))


def dizin_sina(g):
    c = _aday()
    d = c["users"].get("directory") or {}
    model.sart(d, "Dizin sunucusu tanımlı değil")
    ad = kimlik.sade(g["ad"])
    model.sart(ad, "Kullanıcı adı geçersiz")
    s = kimlik.dizin_bul(d, ad)
    model.sart(s, "Sunucuya bağlanıldı ama kullanıcı bulunamadı (ya da hesap kapalı)")
    return {"dn": s[0], "gruplar": s[1]}


def bildirim_sina(g):
    from . import bildirim
    a, ad = _aday()["alerts"], _aday()["system"]["hostname"]
    model.sart(g["kanal"] in ("email", "sms") and a.get(g["kanal"]), "Bu kanal ayarlanmamış")
    if g["kanal"] == "email":
        bildirim.eposta(a["email"], f"[{ad}] Sınama iletisi", "Bozkurt bildirimleri çalışıyor.\n" + time.strftime("%d.%m.%Y %H:%M:%S\n"))
    else:
        bildirim.sms(a["sms"], f"{ad}: Bozkurt sınama iletisi")
    return {"tamam": True}


ISLEM = {f.__name__: f for f in (ayar, kaydet, ornek, sina, rapor, bildirimler, gizli, kullanici, oturum_kapat, dizin_sina, bildirim_sina)}


def calistir(ad, girdi):
    model.sart(ad in ISLEM, "Bilinmeyen işlem")
    try:
        g = json.loads(girdi) if girdi.strip() else {}
    except ValueError:
        raise model.Hata("Girdi JSON değil")
    try:
        return json.dumps(ISLEM[ad](g), ensure_ascii=False, default=str)
    except KeyError as e:
        raise model.Hata(f"Eksik alan: {re.sub(r'[^a-zA-Z0-9_ ]', '', str(e))}")
