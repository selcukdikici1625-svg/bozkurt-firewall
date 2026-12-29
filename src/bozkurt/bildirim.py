"""Yöneticiye uyarı: panel, e-posta, SMS."""
import email.message
import json
import queue
import re
import smtplib
import ssl
import threading
import time
import base64
import urllib.error
import urllib.parse
import urllib.request
from . import depo, model, motor

VARSAYILAN = {"ihlal": ["panel", "email"], "saldiri": ["panel", "email"], "hat": ["panel", "email", "sms"], "servis": ["panel", "email", "sms"],
              "giris": ["panel", "email"], "ayar": ["panel"], "damga": ["panel", "email"], "kaynak": ["panel", "email", "sms"]}
SAATLIK = {"email": 60, "sms": 20}          # taşan uyarı yalnız panelde görünür
NETGSM = "https://api.netgsm.com.tr/sms/rest/v2/send"
_son, _giden, _kuyruk, _kilit = {}, {"email": [], "sms": []}, queue.Queue(5000), threading.Lock()


def _tek(s, n):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(s))[:n]


def eposta(a, konu, metin):
    m = email.message.EmailMessage()
    m["Subject"], m["From"], m["To"] = _tek(konu, 150), a["from"], ", ".join(model.liste(a["to"]))
    m["Date"], m["Message-ID"] = email.utils.formatdate(localtime=True), email.utils.make_msgid(domain=a["from"].split("@")[1])
    m.set_content(metin)
    tur, ctx = a.get("security", "starttls"), ssl.create_default_context()
    try:
        s = smtplib.SMTP_SSL(a["server"], a.get("port", 465), timeout=20, context=ctx) if tur == "ssl" else smtplib.SMTP(a["server"], a.get("port", 587), timeout=20)
        with s:
            if tur == "starttls":
                s.starttls(context=ctx)
            if a.get("username"):
                s.login(a["username"], depo.gizli("smtp"))
            s.send_message(m)
    except (OSError, smtplib.SMTPException) as e:
        raise model.Hata(f"E-posta gönderilemedi: {_tek(e, 200)}")


def sms(a, metin):
    metin = _tek(metin, 150)
    try:
        if a["provider"] == "netgsm":
            g = json.dumps({"msgheader": a["header"], "encoding": "TR", "messages": [{"msg": metin, "no": re.sub(r"\D", "", str(t))} for t in model.liste(a["to"])]}).encode()
            k = base64.b64encode(f"{a['username']}:{depo.gizli('sms')}".encode()).decode()
            y = urllib.request.urlopen(urllib.request.Request(NETGSM, g, {"Content-Type": "application/json", "Authorization": "Basic " + k}), timeout=20).read(4096).decode("utf-8", "replace")
            kod = str(json.loads(y).get("code", "")) if y.strip().startswith("{") else y.split()[0] if y.split() else ""
            model.sart(kod == "00", f"SMS servisi reddetti: {_tek(y, 200)}")
        else:
            for t in model.liste(a["to"]):
                u = a["url"].replace("{telefon}", urllib.parse.quote(str(t))).replace("{mesaj}", urllib.parse.quote(metin))
                if "{sifre}" in u:
                    u = u.replace("{sifre}", urllib.parse.quote(depo.gizli("sms"), safe=""))
                urllib.request.urlopen(u, timeout=20).read(4096)
    except urllib.error.HTTPError as e:
        raise model.Hata(f"SMS servisi HTTP {e.code}: {_tek(e.read(300).decode('utf-8', 'replace'), 200)}")
    except (OSError, ValueError) as e:       # adres parola içerebilir, iletiye konmaz
        raise model.Hata(f"SMS gönderilemedi: {type(e).__name__}")


def uyar(tur, baslik, metin, onem="uyari", anahtar=None):
    """Aynı anahtar bekleme süresi içinde yinelenirse yok sayılır."""
    c = model.oku(motor.CALISAN.read_text())
    a, simdi = c["alerts"], time.time()
    k = (tur, anahtar or baslik)
    with _kilit:
        if simdi - _son.get(k, 0) < 60 * a.get("cooldown_minutes", 30):
            return False
        _son[k] = simdi
        for x in [x for x, z in _son.items() if simdi - z > 86400]:
            del _son[x]
    kanal = model.liste((a.get("events") or {}).get(tur, VARSAYILAN[tur]))
    if not kanal:
        return False
    d = {x: ("bekliyor" if a.get(x) else "ayarlanmamış") if x in kanal else None for x in ("email", "sms")}
    for x in d:
        if d[x] == "bekliyor":
            _giden[x] = [z for z in _giden[x] if simdi - z < 3600]
            if len(_giden[x]) >= SAATLIK[x]:
                d[x] = "saatlik sınır"
            else:
                _giden[x].append(simdi)
    with depo.bag() as b:
        no = b.execute("INSERT INTO bildirim(zaman,onem,tur,baslik,metin,eposta,sms) VALUES(?,?,?,?,?,?,?)", (simdi, onem, tur, _tek(baslik, 200), str(metin)[:2000], d["email"], d["sms"])).lastrowid
    if "bekliyor" in d.values():
        try:
            _kuyruk.put_nowait((no, c["system"]["hostname"], a, d, baslik, metin, simdi))
        except queue.Full:
            pass
    return True


def isci():
    while True:
        no, ad, a, d, baslik, metin, z = _kuyruk.get()
        s = {}
        for x, f in (("email", lambda: eposta(a["email"], f"[{ad}] {baslik}", f"{metin}\n\nZaman: {time.strftime('%d.%m.%Y %H:%M:%S', time.localtime(z))}\nDuvar: {ad}\n")), ("sms", lambda: sms(a["sms"], f"{ad}: {baslik}"))):
            if d[x] == "bekliyor":
                for deneme in range(3):
                    try:
                        f()
                        s[x] = "gönderildi"
                        break
                    except Exception as e:       # bir uyarının hatası diğerlerini durdurmasın
                        s[x] = "HATA: " + _tek(e, 200)
                        time.sleep(5 * (deneme + 1))
        with depo.bag() as b:
            b.execute("UPDATE bildirim SET eposta=COALESCE(?,eposta), sms=COALESCE(?,sms) WHERE id=?", (s.get("email"), s.get("sms"), no))
