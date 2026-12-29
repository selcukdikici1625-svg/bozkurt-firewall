"""Oturum, istatistik, ihlal ve bildirimlerin saklandığı SQLite deposu ile gizli değerler."""
import contextlib
import json
import pathlib
import sqlite3
import time
from . import model, motor

DB = motor.VAR / "izleme.db"
GIZLI = {"smtp": "E-posta sunucusu parolası", "sms": "SMS servis parolası", "ldap": "Dizin (LDAP) hesabı parolası", "agent": "Etki alanı oturum bildirimi anahtarı", "timestamp": "Zaman damgası parolası"}
SEMA = """
CREATE TABLE IF NOT EXISTS oturum(ip TEXT PRIMARY KEY, kullanici TEXT, gruplar TEXT, kaynak TEXT, bas REAL, bit REAL, mac TEXT);
CREATE TABLE IF NOT EXISTS gecmis(ip TEXT, kullanici TEXT, kaynak TEXT, bas REAL, bit REAL);
CREATE TABLE IF NOT EXISTS ziyaret(gun TEXT, kullanici TEXT, ip TEXT, alan TEXT, adet INTEGER, ilk REAL, son REAL, PRIMARY KEY(gun, kullanici, ip, alan)) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS ziyaret_k ON ziyaret(kullanici, gun);
CREATE TABLE IF NOT EXISTS ihlal(id INTEGER PRIMARY KEY, zaman REAL, kullanici TEXT, ip TEXT, tur TEXT, hedef TEXT, adet INTEGER, sayfa INTEGER, onay REAL);
CREATE INDEX IF NOT EXISTS ihlal_z ON ihlal(zaman);
CREATE TABLE IF NOT EXISTS bildirim(id INTEGER PRIMARY KEY, zaman REAL, onem TEXT, tur TEXT, baslik TEXT, metin TEXT, okundu INTEGER DEFAULT 0, eposta TEXT, sms TEXT);
"""


@contextlib.contextmanager
def bag():
    yeni = not DB.exists()
    b = sqlite3.connect(DB, timeout=20)
    try:
        if yeni:
            DB.chmod(0o600)
            b.execute("PRAGMA journal_mode=WAL")
        b.executescript(SEMA)
        b.row_factory = sqlite3.Row
        with b:
            yield b
    finally:
        b.close()


def sor(sql, *p):
    with bag() as b:
        return [dict(r) for r in b.execute(sql, p)]


def temizle(gun):
    s = time.time() - gun * 86400
    with bag() as b:
        b.execute("DELETE FROM ziyaret WHERE gun < ?", (time.strftime("%Y-%m-%d", time.localtime(s)),))
        for t, k in (("ihlal", "zaman"), ("gecmis", "bit"), ("bildirim", "zaman")):
            b.execute(f"DELETE FROM {t} WHERE {k} < ?", (s,))


def gizli_yol(ad):
    model.sart(ad in GIZLI, f"Gizli değer adı: {', '.join(GIZLI)}")
    return motor.ETC / ("damga.sifre" if ad == "timestamp" else f"gizli-{ad}")


def gizli_yaz(ad, x):
    model.sart(x and x.isprintable() and len(x) <= 256, "Değer boş ya da geçersiz")
    model.sart(ad != "agent" or len(x) >= 32, "Bildirim anahtarı en az 32 karakter olmalı (openssl rand -hex 32)")
    motor.yaz(gizli_yol(ad), x + "\n", 0o600)


def gizli(ad, zorunlu=True):
    try:
        return gizli_yol(ad).read_text().rstrip("\n")
    except FileNotFoundError:
        if zorunlu:
            raise model.Hata(f"{GIZLI[ad]} girilmemiş. Komut satırında: secret {ad}")


def oturumlar():
    return [{**o, "gruplar": json.loads(o["gruplar"])} for o in sor("SELECT * FROM oturum WHERE bit > ? ORDER BY kullanici", time.time())]


def rapor(gun=7, kullanici=None):
    """Kullanıcı ve site istatistikleri"""
    model.tam(gun, 1, 730, "gün")
    b = time.strftime("%Y-%m-%d", time.localtime(time.time() - (gun - 1) * 86400))
    z = time.time() - gun * 86400
    if kullanici:
        k = kullanici.lower()
        return {"kullanici": k,
                "siteler": sor("SELECT alan, SUM(adet) adet, COUNT(DISTINCT gun) gun, MIN(ilk) ilk, MAX(son) son FROM ziyaret WHERE kullanici=? AND gun>=? GROUP BY alan ORDER BY adet DESC LIMIT 200", k, b),
                "gunler": sor("SELECT gun, SUM(adet) adet, COUNT(DISTINCT alan) site FROM ziyaret WHERE kullanici=? AND gun>=? GROUP BY gun ORDER BY gun", k, b),
                "ihlaller": sor("SELECT * FROM ihlal WHERE kullanici=? AND zaman>=? ORDER BY zaman DESC LIMIT 200", k, z),
                "oturumlar": sor("SELECT * FROM (SELECT ip, kaynak, bas, bit FROM gecmis WHERE kullanici=? AND bit>=? UNION ALL SELECT ip, kaynak, bas, NULL FROM oturum WHERE kullanici=? AND bit>?) ORDER BY bas DESC LIMIT 50", k, z, k, time.time())}
    return {"kullanicilar": sor("SELECT z.kullanici, SUM(z.adet) adet, COUNT(DISTINCT z.alan) site, MAX(z.son) son, (SELECT COUNT(*) FROM ihlal i WHERE i.kullanici=z.kullanici AND i.zaman>=?) ihlal FROM ziyaret z WHERE z.gun>=? GROUP BY z.kullanici ORDER BY adet DESC LIMIT 500", z, b),
            "siteler": sor("SELECT alan, SUM(adet) adet, COUNT(DISTINCT kullanici) kullanici FROM ziyaret WHERE gun>=? GROUP BY alan ORDER BY adet DESC LIMIT 100", b),
            "gunler": sor("SELECT gun, SUM(adet) adet, COUNT(DISTINCT kullanici) kullanici FROM ziyaret WHERE gun>=? GROUP BY gun ORDER BY gun", b),
            "ihlaller": sor("SELECT * FROM ihlal WHERE zaman>=? ORDER BY zaman DESC LIMIT 500", z)}
