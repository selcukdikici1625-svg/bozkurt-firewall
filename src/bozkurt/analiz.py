"""Kural analizi: hiç çalışmayan, gereksiz, çakışan ve riskli kuralları bulur. Kural örneklerini sunar."""
import pathlib
import yaml
from . import model
from .model import liste

ORNEKLER = [pathlib.Path(__file__).resolve().parent.parent / "ornek-kurallar.yaml",
            pathlib.Path(__file__).resolve().parent.parent.parent / "config/ornek-kurallar.yaml"]
RISKLI = {"telnet": ("tcp", 23), "ftp": ("tcp", 21), "smb": ("tcp", 445), "rdp": ("tcp", 3389), "ssh": ("tcp", 22), "mssql": ("tcp", 1433), "mysql": ("tcp", 3306)}


def _kapsar_ag(a, b):
    """a, b'yi bütünüyle içeriyor mu? None = hepsi"""
    return a is None or (b is not None and all(any(x <= p and q <= y for x, y in a) for p, q in b))


def _kesisir_ag(a, b):
    return a is None or b is None or any(x <= q and p <= y for x, y in a for p, q in b)


def _birlestir(sv):
    if sv is None:
        return None
    c = {}
    for pr, a, b in sorted(sv):
        l = c.setdefault(pr, [])
        if l and a <= l[-1][1] + 1:
            l[-1] = (l[-1][0], max(b, l[-1][1]))
        else:
            l.append((a, b))
    return c


def _kapsar_sv(a, b):
    return a is None or (b is not None and all(pr in a and _kapsar_ag(a[pr], v) for pr, v in b.items()))


def _kesisir_sv(a, b):
    return a is None or b is None or any(pr in a and _kesisir_ag(a[pr], v) for pr, v in b.items())


def coz(m, r):
    z = lambda k: set(m.bolgeler()) if "any" in liste(r.get(k, "any")) else set(liste(r[k]))
    return {"from": z("from"), "to": z("to"), "src": m.aglar(r.get("source", "any"), ""), "dst": m.aglar(r.get("destination", "any"), ""),
            "sv": _birlestir(m.servisler(r.get("service", "any"), "")), "zaman": r.get("schedule"),
            "kim": {("u", str(x).lower()) for x in liste(r.get("users"))} | {("g", str(x).lower()) for x in liste(r.get("groups"))}}


def kapsar(a, b):
    return (a["from"] >= b["from"] and a["to"] >= b["to"] and _kapsar_ag(a["src"], b["src"]) and _kapsar_ag(a["dst"], b["dst"]) and _kapsar_sv(a["sv"], b["sv"])
            and (not a["zaman"] or a["zaman"] == b["zaman"]) and (not a["kim"] or (b["kim"] and a["kim"] >= b["kim"])))


def kesisir(a, b):
    return bool(a["from"] & b["from"] and a["to"] & b["to"]) and _kesisir_ag(a["src"], b["src"]) and _kesisir_ag(a["dst"], b["dst"]) and _kesisir_sv(a["sv"], b["sv"])


def analiz(m, sayac=None, calisma=0):
    """Bulgular: [{'onem': hata|uyari|bilgi, 'kural': no|None, 'baslik', 'aciklama'}]"""
    c, b = m.c, []
    ekle = lambda onem, kural, baslik, aciklama: b.append({"onem": onem, "kural": kural, "baslik": baslik, "aciklama": aciklama})
    izin = lambda r: r["action"] == "permit"
    acik = [(r, coz(m, r)) for r in c["rules"] if not r.get("disabled")]
    disb = {z for z in m.bolgeler() if m.dis_mi(z)}
    nat = set(liste(c["nat"].get("masquerade")))
    giris = set(liste(c["users"].get("login_zones"))) if c["users"].get("enabled") else set()
    for n, (r, k) in enumerate(acik):
        no = r["id"]
        ust = next((q for q, w in acik[:n] if kapsar(w, k)), None)
        if ust:
            if izin(ust) == izin(r):
                ekle("uyari", no, "Gereksiz kural", f"Kural {ust['id']} aynı trafiği daha önce karşılıyor. Bu kural silinebilir.")
            else:
                ekle("hata", no, "Hiç çalışmaz", f"Kural {ust['id']} aynı trafiği daha önce {'izinli geçiriyor' if izin(ust) else 'engelliyor'}. Bu kuralın etkisi yok; numarasını {ust['id']} değerinden küçük yapın.")
            continue
        for q, w in acik[:n]:
            if izin(q) != izin(r) and kesisir(w, k) and not kapsar(k, w):
                ekle("bilgi", no, "Kısmi çakışma", f"Kural {q['id']} bu trafiğin bir bölümünü daha önce {'izinli geçiriyor' if izin(q) else 'engelliyor'}. İstediğiniz buysa sorun yok.")
                break
        for yon in ("from", "to"):
            z = liste(r.get(yon, "any"))
            if "any" not in z and not any(m.bolge_aygitlari(x) for x in z):
                ekle("uyari", no, "Boş bölge", f"{', '.join(z)} bölgesinde arayüz yok; kural yüklenmez.")
        if izin(r):
            hepsi = k["sv"] is None and k["src"] is None and k["dst"] is None
            if k["from"] & disb and not k["src"]:
                ekle("hata", no, "İnternetten içeri açık", "İnternetteki herkes bu kuralla iç ağa ulaşabilir. Kaynak adresi sınırlayın ya da VPN kullanın.")
            elif hepsi and "yonetim" not in k["from"] and not k["kim"]:
                ekle("uyari", no, "Çok geniş izin", "Kaynak, hedef ve servis sınırlanmamış. Gerekenlerle sınırlayın.")
            if k["sv"] is not None and k["to"] & disb and "yonetim" not in k["from"]:
                for ad, (pr, p) in RISKLI.items():
                    if any(x <= p <= y for x, y in k["sv"].get(pr, [])):
                        ekle("uyari", no, f"Riskli servis: {ad}", f"{ad} internete doğru açık. Hedef adresi sınırlayın.")
            eksik = {z for z in k["from"] - disb - {"vpn", "yonetim"} if m.bolge_aygitlari(z)} - nat if k["to"] & disb and "any" not in liste(r.get("from", "any")) else set()
            if eksik:
                ekle("uyari", no, "NAT eksik", f"{', '.join(sorted(eksik))} bölgesi nat.masquerade listesinde değil; internete çıkamaz.")
            if giris and not k["kim"] and k["to"] == disb and k["from"] <= giris:
                ekle("bilgi", no, "Girişli herkese açık", "Giriş yapan her kullanıcı bu kuraldan yararlanır.")
        if k["kim"] and giris and not k["from"] & giris and "any" not in liste(r.get("from", "any")):
            ekle("bilgi", no, "Giriş istenmeyen bölge", "Bu bölgede giriş sayfası açılmaz; kullanıcı ancak etki alanı oturumuyla ya da portal adresinden tanınır.")
        if sayac is not None and calisma > 7 * 86400 and not sayac.get(f"kural:{no}", [0])[0]:
            ekle("bilgi", no, "Kullanılmıyor", "Son yüklemeden beri hiçbir bağlantı bu kurala uymadı.")
    for r in c["rules"]:
        if r.get("disabled"):
            ekle("bilgi", r["id"], "Kapalı kural", "Artık gerekmiyorsa silin.")
        if not r.get("name"):
            ekle("bilgi", r["id"], "Adsız kural", "Ne işe yaradığını sonradan anlamak için ad verin.")
    for p in liste(c["nat"].get("port_forwards")):
        if m.aglar(p.get("source", "any"), "") is None:
            for ad, (pr, x) in RISKLI.items():
                if any(q == pr and s <= x <= t for q, s, t in m.servisler(p["service"], "")):
                    ekle("hata", None, f"{ad} internete açık", f"Port yönlendirme '{p['name']}' {ad} servisini herkese açıyor. source ile sınırlayın ya da VPN kullanın.")
    sira = {"hata": 0, "uyari": 1, "bilgi": 2}
    return sorted(b, key=lambda x: (sira[x["onem"]], x["kural"] or 0))


def ornekler():
    for p in ORNEKLER:
        if p.exists():
            return yaml.safe_load(p.read_text())
    return []


def bos_no(c, izin):
    """Engelleyen örnek, ilk izin kuralının önüne; izin veren sona yerleşir."""
    dolu = {r["id"] for r in c["rules"]}
    if izin:
        n = max(dolu | {190}) // 10 * 10 + 10
    else:
        ilk = min([r["id"] for r in c["rules"] if r["action"] == "permit" and "yonetim" not in liste(r.get("from", "any"))] or [100])
        n = max([x for x in range(1, ilk) if x not in dolu] or [0])
        n = next((x for x in range(ilk - ilk % 10 - 10, 0, -10) if x not in dolu and x > 10), n)
        model.sart(n, "İzin kurallarından önce boş numara kalmadı; kuralları yeniden numaralayın")
    while n in dolu:
        n += 1
    return n


def ornek_ekle(c, kimlik):
    o = next((x for x in ornekler() if x["id"] == kimlik), None)
    model.sart(o, f"Örnek yok: {kimlik}")
    for t in ("networks", "services"):
        for ad, v in ((o.get("objects") or {}).get(t) or {}).items():
            c["objects"].setdefault(t, {}).setdefault(ad, v)
    r = {"id": bos_no(c, o["rule"]["action"] == "permit"), "name": o["title"], **o["rule"]}
    c["rules"].append(r)
    return r["id"]


def yeniden_numarala(c):
    for n, r in enumerate(sorted(c["rules"], key=lambda r: r["id"]), 1):
        r["id"] = n * 10
