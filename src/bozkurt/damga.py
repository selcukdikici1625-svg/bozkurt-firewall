"""Kayıt mührüne RFC 3161 zaman damgası alır ve doğrular.

Damgalanan dosya, bütün kayıt özetlerini içeren zincirin o anki kopyasıdır; tek damga o güne kadarki
bütün kayıtları kapsar. Sunucuya yalnız SHA-256 özeti gider, kayıt içeriği gitmez.

Sağlayıcılar
  kamusm   TÜBİTAK Kamu SM: RFC 3161 isteği + 'identity' başlığı (müşteri no ve parola)
  rfc3161  Standart sunucu: kimliksiz, kullanıcı adı/parola (basic) ya da istemci sertifikası (cert)
"""
import datetime
import hashlib
import json
import os
import pathlib
import pwd
import secrets
import tarfile
import tempfile
import time
from . import model, motor

KAYIT = pathlib.Path("/var/log/bozkurt")
SIFRE = motor.ETC / "damga.sifre"
KOK = motor.ETC / "damga-kok.pem"            # sağlayıcının kök (ve varsa alt kök) sertifikaları
ISTEMCI = motor.ETC / "damga-istemci.pem"    # auth: cert için sertifika + anahtar
DURUM = motor.VAR / "damga.json"
KAMUSM_URL = "http://zd.kamusm.gov.tr"
KAMUSM_POLITIKA = "2.16.792.1.2.1.1.5.7.3.1"
SHA256 = "2.16.840.1.101.3.4.2.1"


# ---------- DER (yalnız gereken kadarı)
def der(etiket, b):
    n = len(b)
    if n > 127:
        u = n.to_bytes((n.bit_length() + 7) // 8, "big")
        return bytes([etiket, 0x80 | len(u)]) + u + b
    return bytes([etiket, n]) + b


def tamsayi(x):
    return der(2, x.to_bytes(x.bit_length() // 8 + 1, "big"))


def oid(s):
    p = [int(x) for x in s.split(".")]
    c = b""
    for x in [p[0] * 40 + p[1]] + p[2:]:
        y = [x & 127]
        x >>= 7
        while x:
            y.append(x & 127 | 128)
            x >>= 7
        c += bytes(reversed(y))
    return der(6, c)


def ogeler(b):
    """DER içeriğini (etiket, içerik, ham) listesine ayırır."""
    c, i = [], 0
    while i < len(b):
        bas = i
        if i + 2 > len(b):
            raise ValueError("kısa DER")
        e, n = b[i], b[i + 1]
        i += 2
        if n & 0x80:
            k = n & 0x7f
            if not 1 <= k <= 4:
                raise ValueError("desteklenmeyen DER uzunluğu")
            n = int.from_bytes(b[i:i + k], "big")
            i += k
        if i + n > len(b):
            raise ValueError("kısa DER")
        c.append((e, b[i:i + n], b[bas:i + n]))
        i += n
    return c


def metinler(b):
    c = []
    for e, ic, _ in ogeler(b):
        if e in (0x0c, 0x13, 0x16):
            c.append(ic.decode("utf-8", "replace"))
        elif e & 0x20:
            c += metinler(ic)
    return c


# ---------- istek
def istek(ozet, nonce, politika=None):
    return der(0x30, tamsayi(1) + der(0x30, der(0x30, oid(SHA256)) + der(4, ozet)) + (oid(politika) if politika else b"")
               + tamsayi(nonce) + der(1, b"\xff"))


def kamusm_kimlik(musteri, parola, ozet, tuz=None, iv=None):
    """Kamu SM 'identity' başlığı: özet, paroladan türetilen anahtarla şifrelenir (PBKDF2-SHA256/100, AES-256-CBC)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    tuz, iv = tuz or secrets.token_bytes(8), iv or secrets.token_bytes(16)
    k = hashlib.pbkdf2_hmac("sha256", parola.encode(), tuz, 100, 32)
    d = 16 - len(ozet) % 16
    s = Cipher(algorithms.AES(k), modes.CBC(iv)).encryptor()
    sifreli = s.update(ozet + bytes([d]) * d) + s.finalize()
    return der(0x30, tamsayi(int(musteri)) + der(4, tuz) + tamsayi(100) + der(4, iv) + der(4, sifreli)).hex()


def ayar():
    g = model.oku(motor.CALISAN.read_text())["logging"]
    t = dict(g.get("timestamp") or {})
    if not t and g.get("timestamp_url"):                      # 1.0.0 ayarı
        t = {"enabled": True, "provider": "rfc3161", "url": g["timestamp_url"]}
    if t.get("provider") == "kamusm":
        t.setdefault("url", KAMUSM_URL)
    return t


def _parola():
    try:
        return SIFRE.read_text().rstrip("\n")
    except FileNotFoundError:
        raise model.Hata("Parola girilmemiş. Komut satırında: timestamp password")


def _kacir(s):
    return str(s).replace("\\", "\\\\").replace('"', '\\"')


def _okunur(b):
    return "".join(x if x.isprintable() else " " for x in b[:200].decode("utf-8", "replace")).strip()


def _gonder(a, govde, basliklar):
    """curl ile gönderir. Gizli değerler süreç listesinde görünmesin diye stdin'den verilir."""
    k = [f'url = "{_kacir(a["url"])}"', 'proto = "=http,https"', "silent", "show-error", "max-time = 60", "max-filesize = 1048576"]
    k += [f'header = "{b}: {v}"' for b, v in {"Content-Type": "application/timestamp-query", **basliklar}.items()]
    if a.get("auth") == "basic":
        k.append(f'user = "{_kacir(a["username"])}:{_kacir(_parola())}"')
    if a.get("auth") == "cert":
        k.append(f'cert = "{ISTEMCI}"')
    with tempfile.TemporaryDirectory() as t:
        g, c = pathlib.Path(t, "istek"), pathlib.Path(t, "yanit")
        g.write_bytes(govde)
        k += [f'data-binary = "@{g}"', f'output = "{c}"', 'write-out = "%{http_code}"']
        kod, cik = motor.calistir("curl", "-q", "-K", "-", giris="\n".join(k) + "\n", sure=90)
        if kod:
            raise model.Hata("Sunucuya ulaşılamadı: " + cik.lstrip("0")[-300:])
        y = c.read_bytes() if c.exists() else b""
    if cik[-3:] != "200":
        raise model.Hata(f"Sunucu HTTP {cik[-3:]} döndürdü: {_okunur(y)}")
    return y


# ---------- doğrulama
def coz(yanit):
    """TimeStampResp -> imzalı belirteç (DER). Ret ise sunucunun gerekçesini bildirir."""
    try:
        ic = ogeler(ogeler(yanit)[0][1])
        durum = int.from_bytes(ogeler(ic[0][1])[0][1], "big")
        if durum not in (0, 1):
            raise model.Hata("Sunucu damga vermedi: " + ("; ".join(metinler(ic[0][1])) or f"durum {durum}"))
        return ic[1][2]
    except (ValueError, IndexError):
        raise model.Hata("Sunucudan geçerli bir zaman damgası gelmedi: " + _okunur(yanit))


def _bilgi(tst):
    o = ogeler(ogeler(tst)[0][1])
    alg, oz = ogeler(o[2][1])
    z = o[4][1].decode().rstrip("Z").split(".")[0]
    return {"alg": ogeler(alg[1])[0][2], "ozet": oz[1], "seri": format(int.from_bytes(o[3][1], "big"), "x"),
            "zaman": datetime.datetime.strptime(z, "%Y%m%d%H%M%S").replace(tzinfo=datetime.timezone.utc),
            "nonce": next((int.from_bytes(x[1], "big") for x in o[5:] if x[0] == 2), None)}


def dogrula(veri, yanit, nonce=None):
    """İmza, özet ve (verildiyse) nonce denetlenir. Kök sertifika varsa sertifika zinciri de denetlenir."""
    belirtec = coz(yanit)
    with tempfile.TemporaryDirectory() as t:
        b, c, v, y = (pathlib.Path(t, x) for x in ("belirtec", "tst", "veri", "yanit"))
        b.write_bytes(belirtec), v.write_bytes(veri), y.write_bytes(yanit)
        kod, h = motor.calistir("openssl", "cms", "-verify", "-noverify", "-binary", "-inform", "DER", "-in", str(b), "-out", str(c))
        if kod:
            raise model.Hata("Damganın imzası geçersiz: " + h[-200:])
        try:
            d = _bilgi(c.read_bytes())
        except (ValueError, IndexError):
            raise model.Hata("Damganın içeriği okunamadı")
        if d["alg"] != oid(SHA256) or d["ozet"] != hashlib.sha256(veri).digest():
            raise model.Hata("Damga bu dosyaya ait değil")
        if nonce is not None and d["nonce"] != nonce:
            raise model.Hata("Damga bu isteğe ait değil (nonce farklı)")
        kok = KOK.exists()
        if kok:      # süresi dolmuş sertifika, damganın verildiği ana göre değerlendirilir
            kod, h = motor.calistir("openssl", "ts", "-verify", "-data", str(v), "-in", str(y), "-CAfile", str(KOK),
                                    "-partial_chain", "-attime", str(int(d["zaman"].timestamp())))
            if kod:
                raise model.Hata("Damga, tanımlı kök sertifikaya bağlanmıyor: " + h[-300:])
    return {"zaman": d["zaman"], "seri": d["seri"], "kok": kok}


# ---------- damgalama
def durum_oku():
    try:
        return json.loads(DURUM.read_text())
    except (OSError, ValueError):
        return {}


def _durum_yaz(**k):
    motor.yaz(DURUM, json.dumps({**durum_oku(), **k}, ensure_ascii=False))


def _dosya_yaz(p, b):
    g = p.with_name("." + p.name)
    g.write_bytes(b)
    g.chmod(0o640)
    os.chown(g, 0, KAYIT.stat().st_gid)
    os.replace(g, p)


def damgalilar():
    return sorted(p for p in KAYIT.glob("muhur-*.zincir") if p.with_suffix(".tsr").exists())


def bekliyor():
    z = KAYIT / "muhur.zincir"
    if not z.exists() or not z.stat().st_size:
        return False
    d = damgalilar()
    return not d or d[-1].read_bytes() != z.read_bytes()


def damgala(elle=False):
    """Yeni mühür varsa damga alır, bilgi metni döner."""
    with motor.Kilit("damga-kilit"):
        a = ayar()
        if not a.get("enabled"):
            if elle:
                raise model.Hata("Zaman damgası kapalı (logging.timestamp.enabled)")
            return "Zaman damgası kapalı"
        if not bekliyor():
            return "Damgalanacak yeni kayıt yok"          # boşuna kontör harcanmaz
        if durum_oku().get("durdu") and not elle:
            return "Önceki yanıt geçersizdi; kontör harcanmasın diye duruldu. Denemek için: timestamp now"
        veri = (KAYIT / "muhur.zincir").read_bytes()
        ozet, nonce, geldi, y = hashlib.sha256(veri).digest(), secrets.randbits(64) | 1 << 63, False, b""
        try:
            if a["provider"] == "kamusm":
                y = _gonder(a, istek(ozet, nonce, KAMUSM_POLITIKA), {"identity": kamusm_kimlik(a["username"], _parola(), ozet), "User-Agent": "bozkurt"})
            else:
                y = _gonder(a, istek(ozet, nonce), {})
            coz(y)
            geldi = True
            d = dogrula(veri, y, nonce)
        except model.Hata as e:
            if geldi:       # kontör düşmüş olabilir: yanıt incelenmek üzere saklanır, otomatik deneme durur
                _dosya_yaz(KAYIT / "damga-gecersiz.tsr", y)
            _durum_yaz(hata=str(e)[:500], durdu=geldi)
            motor.calistir("logger", "-t", "bozkurt", "-p", "auth.err", f"zaman damgası alınamadı: {str(e)[:300]}")
            raise
        ad = "muhur-" + datetime.datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        _dosya_yaz(KAYIT / f"{ad}.zincir", veri)
        _dosya_yaz(KAYIT / f"{ad}.tsr", y)
        _durum_yaz(hata=None, durdu=False, son=d["zaman"].timestamp())
        yerel = d["zaman"].astimezone()
        motor.calistir("logger", "-t", "bozkurt", f"zaman damgası alındı: {ad}.tsr {yerel:%d.%m.%Y %H:%M:%S} seri={d['seri']}")
        s = f"Damga alındı: {yerel:%d.%m.%Y %H:%M:%S}, seri {d['seri']}"
        if abs(d["zaman"].timestamp() - time.time()) > 300:
            s += "\nUYARI: duvarın saati damga sunucusundan 5 dakikadan fazla farklı"
        if not d["kok"]:
            s += f"\nUYARI: kök sertifika tanımlı değil ({KOK}); damgayı kimin verdiği denetlenemedi"
    if a["provider"] == "kamusm":
        try:
            s += f"\nKalan kontör: {bakiye()}"
        except model.Hata as e:
            s += f"\nKontör öğrenilemedi: {e}"
    return s


def bakiye():
    a = ayar()
    if a.get("provider") != "kamusm":
        raise model.Hata("Kontör sorgusu yalnız Kamu SM için vardır")
    no, ms = str(a["username"]), str(int(time.time() * 1000))
    y = _gonder(a, b"", {"identity": kamusm_kimlik(no, _parola(), hashlib.sha1((no + ms).encode()).digest()),
                         "credit_req": no, "credit_req_time": ms, "User-Agent": "bozkurt"})
    try:
        n = int(y.decode("ascii").strip())
    except ValueError:
        raise model.Hata("Kontör öğrenilemedi: " + _okunur(y))
    _durum_yaz(bakiye=n)
    if n < 30:
        motor.calistir("logger", "-t", "bozkurt", "-p", "auth.warning", f"zaman damgası kontörü azaldı: {n}")
    return n


def hepsini_dogrula():
    """Zinciri, bütün damgaları ve damgalı kopyaların bugünkü zincirle uyumunu denetler: (sağlam mı, satırlar)"""
    kod, c = motor.calistir("/usr/local/lib/bozkurt/muhurle.sh", "--dogrula", sure=3600)
    sag, s = kod == 0, c.splitlines()
    z = KAYIT / "muhur.zincir"
    simdi = z.read_bytes() if z.exists() else b""
    for p in damgalilar():
        v = p.read_bytes()
        try:
            d = dogrula(v, p.with_suffix(".tsr").read_bytes())
            if not simdi.startswith(v):
                raise model.Hata("damgadan sonra zincir değiştirilmiş")
            s.append(f"damga geçerli  {p.stem}  {d['zaman'].astimezone():%d.%m.%Y %H:%M:%S}" + ("" if d["kok"] else "  (kök denetlenmedi)"))
        except model.Hata as e:
            sag = False
            s.append(f"DAMGA GEÇERSİZ {p.stem}: {e}")
    if not damgalilar():
        s.append("Hiç zaman damgası yok")
    return sag, s


def paket(bas, son):
    """İki gün arasındaki kayıtları, zinciri ve damgayı tek dosyada toplar (resmî talep için)."""
    try:
        b, e = (datetime.datetime.strptime(x, "%Y%m%d") for x in (bas, son))
    except ValueError:
        raise model.Hata("Tarih YYYYAAGG olmalı: timestamp export 20270101 20270115")
    model.sart(b <= e, "Başlangıç bitişten sonra")
    ust = (e + datetime.timedelta(days=1)).strftime("%Y%m%d")     # kayıt, ertesi gece döndürülür
    d = [p for p in sorted(KAYIT.glob("*.log-*.gz")) if bas <= p.name.split(".log-")[1][:8] <= ust]
    model.sart(d, "Bu aralıkta döndürülmüş kayıt yok")
    dm = next((x for x in damgalilar() if all(f" {p.name}\n".encode() in x.read_bytes() for p in d)), None)
    u = pwd.getpwnam(os.environ.get("SUDO_USER", "root"))
    yol = pathlib.Path(u.pw_dir, f"bozkurt-kayit-{bas}-{son}.tar.gz")
    aciklama = ("Bozkurt kayıt paketi\n\n1) 'sha256sum <kayıt>' çıktısı, zincir dosyasındaki ikinci sütunla aynı olmalı.\n"
                "2) Damga: openssl ts -verify -data muhur-X.zincir -in muhur-X.tsr -CAfile <sağlayıcının kök sertifikası>\n"
                "3) Damga zamanı: openssl ts -reply -in muhur-X.tsr -text\n" + ("" if dm else "\nUYARI: bu kayıtların tamamını kapsayan zaman damgası yok.\n"))
    try:        # ev dizini kullanıcının: var olan dosya ya da bağ üzerine yazılmaz
        fd = os.open(yol, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except FileExistsError:
        raise model.Hata(f"Dosya zaten var: {yol}")
    with os.fdopen(fd, "wb") as f, tempfile.TemporaryDirectory() as t:
        o = pathlib.Path(t, "OKU.txt")
        o.write_text(aciklama)
        with tarfile.open(fileobj=f, mode="w:gz") as tar:
            for p in d + ([dm, dm.with_suffix(".tsr")] if dm else [KAYIT / "muhur.zincir"]) + ([KOK] if KOK.exists() else []) + [o]:
                if p.exists():
                    tar.add(p, arcname=p.name)
        os.fchown(f.fileno(), u.pw_uid, u.pw_gid)
    return f"{yol} ({len(d)} kayıt dosyası, " + (f"damga {dm.stem})" if dm else "KAPSAYAN DAMGA YOK)")


def ozet():
    """Panel ve 'show timestamp' için"""
    a, d = ayar(), durum_oku()
    return {"acik": bool(a.get("enabled")), "saglayici": a.get("provider"), "son": d.get("son"), "hata": d.get("hata"), "bakiye": d.get("bakiye"),
            "adet": len(damgalilar()), "bekliyor": bekliyor(), "kok": KOK.exists()}
