"""Yapılandırmayı okur, doğrular ve nesneleri çözer.

Buradaki her değer sonradan başka servislerin yapılandırma dosyalarına yazılır.
Bu yüzden denetim katıdır: tanınmayan anahtar, ad veya adres kabul edilmez.
"""
import ipaddress as ip
import re
import yaml


class Hata(Exception):
    """Kullanıcıya gösterilecek yapılandırma hatası."""


AD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$")
AYGIT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,14}$")
ALAN = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
GIZLI = re.compile(r"^[\x21\x23-\x5b\x5d-\x7e]{12,128}$")   # boşluk, tırnak ve ters bölü yok
KISI = re.compile(r"^[^\W_][\w .@-]{0,63}$")            # kullanıcı ve grup adı
TELEFON = re.compile(r"^\+?\d{10,14}$")
EPOSTA = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{3,200}$")
OLAYLAR = {"ihlal": "Yasak alana erişim denemesi", "saldiri": "Saldırı engellendi", "hat": "İnternet hattı", "servis": "Servis arızası",
           "giris": "Başarısız yönetici girişleri", "ayar": "Ayar değişikliği", "damga": "Zaman damgası", "kaynak": "Disk ya da oturum tablosu doluyor"}
KANALLAR = ("panel", "email", "sms")
SAAT = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")
GUNLER = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]

SERVISLER = {
    "http": ["tcp/80"], "https": ["tcp/443"], "web": ["tcp/80", "tcp/443"], "quic": ["udp/443"],
    "dns": ["udp/53", "tcp/53"], "dot": ["tcp/853"], "ntp": ["udp/123"], "ssh": ["tcp/22"], "telnet": ["tcp/23"],
    "rdp": ["tcp/3389", "udp/3389"], "smb": ["tcp/445", "tcp/139"], "ldap": ["tcp/389", "udp/389", "tcp/636"],
    "kerberos": ["tcp/88", "udp/88"], "smtp": ["tcp/25"], "submission": ["tcp/587", "tcp/465"],
    "imap": ["tcp/143", "tcp/993"], "pop3": ["tcp/110", "tcp/995"], "ftp": ["tcp/21"], "sip": ["udp/5060", "tcp/5060", "tcp/5061"],
    "rtp": ["udp/10000-20000"], "mssql": ["tcp/1433"], "mysql": ["tcp/3306"], "postgres": ["tcp/5432"],
    "snmp": ["udp/161"], "syslog": ["udp/514", "tcp/514"], "radius": ["udp/1812", "udp/1813"], "ping": ["icmp"],
}
# Bir bölgenin duvarın KENDİSİNE erişebileceği servisler
YEREL = {"ssh": "tcp/22", "panel": "tcp/9090", "dns": ["udp/53", "tcp/53"], "ntp": "udp/123", "snmp": "udp/161", "ping": "icmp"}

PORTAL_IP = "10.255.255.1"

KOK = {"system", "interfaces", "zones", "objects", "rules", "nat", "routing", "vpn", "ips", "dns_filter", "threat", "qos", "ha", "logging", "users", "alerts"}


def oku(metin):
    try:
        c = yaml.safe_load(metin)
    except yaml.YAMLError as e:
        raise Hata(f"YAML okunamadı: {e}")
    if not isinstance(c, dict):
        raise Hata("Yapılandırma boş ya da biçimi yanlış")
    for k in KOK:
        if c.get(k) is None:
            c[k] = [] if k in ("interfaces", "rules") else {}
    return c


def yaz(c):
    return yaml.safe_dump(c, allow_unicode=True, sort_keys=False, default_flow_style=None, width=150)


def liste(x):
    return x if isinstance(x, list) else [] if x is None else [x]


def anahtar(d, izinli, yer):
    if not isinstance(d, dict):
        raise Hata(f"{yer}: anahtar/değer bekleniyordu")
    fazla = set(d) - set(izinli)
    if fazla:
        raise Hata(f"{yer}: bilinmeyen anahtar: {', '.join(map(str, sorted(fazla, key=str)))}")


def sart(ok, mesaj):
    if not ok:
        raise Hata(mesaj)


def eslesir(kalip, x):
    return isinstance(x, str) and bool(kalip.match(x)) and "\n" not in x


def adres4(x, yer):
    try:
        return ip.IPv4Address(str(x))
    except ValueError:
        raise Hata(f"{yer}: geçersiz IPv4 adresi: {x}")


def ag4(x, yer, strict=True):
    try:
        return ip.IPv4Network(str(x), strict=strict)
    except ValueError:
        raise Hata(f"{yer}: geçersiz IPv4 ağı: {x}")


def arayuz4(x, yer):
    sart("/" in str(x), f"{yer}: adres maske içermeli (örnek 10.0.0.1/24)")
    try:
        return ip.IPv4Interface(str(x))
    except ValueError:
        raise Hata(f"{yer}: geçersiz adres: {x}")


def tam(x, alt, ust, yer):
    sart(isinstance(x, int) and not isinstance(x, bool) and alt <= x <= ust, f"{yer}: {alt}-{ust} arası tam sayı olmalı: {x}")
    return x


def port_coz(s, yer):
    """'tcp/80' -> ('tcp',80,80); 'icmp' -> ('icmp',0,0)"""
    if s in ("icmp", "esp", "gre"):
        return (s, 0, 0)
    m = re.fullmatch(r"(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?", str(s))
    sart(m, f"{yer}: geçersiz servis: {s}")
    a, b = int(m[2]), int(m[3] or m[2])
    sart(1 <= a <= b <= 65535, f"{yer}: geçersiz port aralığı: {s}")
    return (m[1], a, b)


class Model:
    def __init__(self, c):
        self.c = c
        self.denetle()

    # ---- nesneler
    def aglar(self, x, yer, derin=0):
        """Ağ ifadesini birleştirilmiş (ilk, son) aralıklarına çevirir. None = any"""
        sart(derin < 8, f"{yer}: nesneler birbirini çağırıyor")
        ham = []
        for v in liste(x):
            v = str(v)
            if v == "any":
                return None
            if v in self.c["objects"].get("networks", {}):
                alt = self.aglar(self.c["objects"]["networks"][v], f"nesne {v}", derin + 1)
                if alt is None:
                    return None
                ham += alt
            elif re.fullmatch(r"[\d.]+-[\d.]+", v):
                a, b = (int(adres4(p, yer)) for p in v.split("-"))
                sart(a <= b, f"{yer}: ters aralık: {v}")
                ham.append((a, b))
            elif re.match(r"^\d", v):
                n = ag4(v, yer)
                ham.append((int(n[0]), int(n[-1])))
            else:
                raise Hata(f"{yer}: tanımsız ağ nesnesi: {v}")
        sart(ham, f"{yer}: boş ağ listesi")
        son = []
        for a, b in sorted(ham):
            if son and a <= son[-1][1] + 1:
                son[-1] = (son[-1][0], max(b, son[-1][1]))
            else:
                son.append((a, b))
        return son

    def servisler(self, x, yer, derin=0):
        sart(derin < 8, f"{yer}: nesneler birbirini çağırıyor")
        cikti = []
        for v in liste(x):
            v = str(v)
            if v == "any":
                return None
            tanim = self.c["objects"].get("services", {}).get(v) or SERVISLER.get(v)
            if tanim:
                alt = self.servisler(tanim, f"servis {v}", derin + 1)
                if alt is None:
                    return None
                cikti += alt
            else:
                cikti.append(port_coz(v, yer))
        sart(cikti, f"{yer}: boş servis listesi")
        return sorted(set(cikti))

    # ---- yardımcılar
    def dis_mi(self, z):
        return bool((self.c["zones"].get(z) or {}).get("external"))

    def aygit(self, i):
        return f"vlan{i['vlan']}" if "vlan" in i else i["device"]

    def bolge_aygitlari(self, z):
        d = [self.aygit(i) for i in self.c["interfaces"] if i.get("zone") == z]
        if z == "vpn":
            d += [f"ipsec{n}" for n in range(1, len(self.c["vpn"].get("sites") or []) + 1)]
            if (self.c["vpn"].get("remote_access") or {}).get("enabled"):
                d.append("vpns*")
        return d

    def bolgeler(self):
        return list(self.c["zones"])

    def arayuzler(self, dis=None):
        return [i for i in self.c["interfaces"] if i.get("zone") and (dis is None or self.dis_mi(i["zone"]) == dis)]

    def ic_aglar(self):
        return [str(ip.IPv4Interface(i["address"]).network) for i in self.arayuzler(False) if i.get("address", "dhcp") != "dhcp"]

    def ha(self):
        h = self.c["ha"]
        return h if h.get("enabled") else None

    # ---- doğrulama
    def denetle(self):
        c = self.c
        anahtar(c, KOK, "kök")
        s = c["system"]
        anahtar(s, ("hostname", "domain", "timezone", "ntp"), "system")
        sart(eslesir(ALAN, s.get("hostname")) and "." not in s["hostname"], "system.hostname geçersiz")
        sart(eslesir(ALAN, s.get("domain", "yerel.lan")), "system.domain geçersiz")
        sart(re.fullmatch(r"[A-Za-z_]+(/[A-Za-z_+-]+)?", str(s.get("timezone", "Europe/Istanbul"))), "system.timezone geçersiz")
        for n in liste(s.get("ntp")):
            sart(eslesir(ALAN, str(n)), f"system.ntp geçersiz: {n}")

        sart(isinstance(c["zones"], dict) and c["zones"], "zones boş olamaz")
        for z, o in c["zones"].items():
            sart(eslesir(AD, z) and z != "any", f"bölge adı geçersiz: {z}")
            o = c["zones"][z] = o or {}
            anahtar(o, ("external", "services", "description"), f"zones.{z}")
            for v in liste(o.get("services")):
                sart(v in YEREL, f"zones.{z}: bilinmeyen yerel servis {v} (izinli: {', '.join(YEREL)})")
                sart(not (o.get("external") and v != "ping"), f"zones.{z}: dış bölgeye '{v}' açılamaz. Uzaktan yönetim için VPN kullanın.")
        self._arayuz_denetle()
        o = c["objects"]
        anahtar(o, ("networks", "services"), "objects")
        for tur in ("networks", "services"):
            o[tur] = o.get(tur) or {}
            for ad, v in o[tur].items():
                sart(eslesir(AD, str(ad)) and str(ad) != "any" and not str(ad)[0].isdigit(), f"nesne adı geçersiz (harfle başlamalı): {ad}")
                (self.aglar if tur == "networks" else self.servisler)(v, f"objects.{tur}.{ad}")
        gorulen = set()
        for r in c["rules"]:
            anahtar(r, ("id", "name", "from", "to", "source", "destination", "service", "action", "log", "schedule", "disabled", "users", "groups", "alert"), "rules")
            yer = f"kural {r.get('id')}"
            tam(r.get("id"), 1, 999999, "rules.id")
            sart(r["id"] not in gorulen, f"{yer}: numara iki kez kullanılmış")
            gorulen.add(r["id"])
            sart(r.get("action") in ("permit", "deny", "reject"), f"{yer}: action permit, deny ya da reject olmalı")
            sart("name" not in r or re.fullmatch(r"[\w .,/()+-]{1,60}", str(r["name"])), f"{yer}: name geçersiz")
            for y in ("from", "to"):
                for z in liste(r.get(y, "any")):
                    sart(z == "any" or z in c["zones"], f"{yer}: tanımsız bölge: {z}")
            self.aglar(r.get("source", "any"), yer)
            self.aglar(r.get("destination", "any"), yer)
            self.servisler(r.get("service", "any"), yer)
            for k in ("users", "groups"):
                for v in liste(r.get(k)):
                    sart(eslesir(KISI, v), f"{yer}: {k} geçersiz: {v}")
            if r.get("users") or r.get("groups"):
                sart(c["users"].get("enabled"), f"{yer}: kullanıcı/grup kuralı için users.enabled: true olmalı")
            z = r.get("schedule")
            if z:
                anahtar(z, ("days", "start", "end"), yer)
                for g in liste(z.get("days")):
                    sart(g in GUNLER, f"{yer}: gün İngilizce tam ad olmalı: {g}")
                sart(("start" in z) == ("end" in z), f"{yer}: start ve end birlikte yazılmalı")
                if "start" in z:
                    sart(eslesir(SAAT, z["start"]) and eslesir(SAAT, z["end"]) and z["start"] < z["end"],
                         f'{yer}: saatler "08:00" gibi tırnaklı ve start < end olmalı')
        c["rules"].sort(key=lambda r: r["id"])
        self._nat_denetle()
        self._yonlendirme_denetle()
        self._vpn_denetle()
        self._diger_denetle()

    def _arayuz_denetle(self):
        c, adlar, aygitlar, agler = self.c, set(), set(), []
        sart(c["interfaces"], "en az bir arayüz gerekli")
        for i in c["interfaces"]:
            anahtar(i, ("name", "device", "parent", "vlan", "zone", "address", "gateway", "bond", "mtu", "dhcp", "description", "metric", "check"), "interfaces")
            yer = f"arayüz {i.get('name')}"
            sart(eslesir(AD, i.get("name")), f"{yer}: ad geçersiz")
            sart(i["name"] not in adlar, f"{yer}: ad iki kez kullanılmış")
            if "vlan" in i:
                tam(i["vlan"], 1, 4094, yer)
                sart(i.get("parent") in adlar, f"{yer}: parent daha önce tanımlı bir arayüz olmalı")
            else:
                sart(eslesir(AYGIT, i.get("device")), f"{yer}: device geçersiz")
            adlar.add(i["name"])
            sart(self.aygit(i) not in aygitlar, f"{yer}: aygıt iki kez kullanılmış: {self.aygit(i)}")
            aygitlar.add(self.aygit(i))
            for b in liste(i.get("bond")):
                sart(eslesir(AYGIT, b) and b not in aygitlar, f"{yer}: bond üyesi geçersiz: {b}")
                aygitlar.add(b)
            if "metric" in i or "check" in i:
                sart(i.get("zone") in c["zones"] and self.dis_mi(i["zone"]), f"{yer}: metric ve check yalnız dış hatlarda kullanılır")
                tam(i.get("metric", 100), 1, 9999, yer)
                for q in liste(i.get("check")):
                    adres4(q, yer)
            if "mtu" in i:
                tam(i["mtu"], 1280, 9216, yer)
            if i.get("zone"):
                sart(i["zone"] in c["zones"] and i["zone"] != "vpn", f"{yer}: geçersiz bölge {i['zone']}")
                sart(i.get("address"), f"{yer}: address gerekli")
            if i.get("address") and i["address"] != "dhcp":
                a = arayuz4(i["address"], yer)
                for n, ad in agler:
                    sart(not n.overlaps(a.network), f"{yer}: ağ {ad} ile çakışıyor")
                agler.append((a.network, i["name"]))
                if i.get("gateway"):
                    sart(adres4(i["gateway"], yer) in a.network, f"{yer}: gateway bu ağda değil")
                if i.get("dhcp"):
                    d = i["dhcp"]
                    anahtar(d, ("range", "lease", "dns", "reservations"), yer)
                    p = str(d.get("range", "")).split("-")
                    sart(len(p) == 2, f"{yer}: dhcp.range 'ilk-son' olmalı")
                    x, y = (adres4(q, yer) for q in p)
                    sart(x in a.network and y in a.network and x <= y and not x <= a.ip <= y, f"{yer}: dhcp.range ağ dışında ya da duvarın adresini içeriyor")
                    tam(d.get("lease", 28800), 300, 604800, yer)
                    for q in liste(d.get("dns")):
                        adres4(q, yer)
                    for k in liste(d.get("reservations")):
                        anahtar(k, ("mac", "ip"), yer)
                        sart(re.fullmatch(r"([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}", str(k.get("mac"))), f"{yer}: MAC geçersiz")
                        sart(adres4(k.get("ip"), yer) in a.network, f"{yer}: rezervasyon ağ dışında")
            else:
                sart(not i.get("dhcp"), f"{yer}: DHCP sunucusu için sabit adres gerekli")
        sart(any(self.dis_mi(z) for z in c["zones"]), "en az bir bölge external: true olmalı")
        sart(any(liste(o.get("services")).count("ssh") and self.bolge_aygitlari(z) for z, o in c["zones"].items()),
             "hiçbir bölgeye ssh açık değil; kendinizi dışarıda bırakırsınız")

    def _nat_denetle(self):
        n = self.c["nat"]
        anahtar(n, ("masquerade", "pool", "port_forwards", "static"), "nat")
        for z in liste(n.get("masquerade")):
            sart(z in self.c["zones"] and not self.dis_mi(z), f"nat.masquerade: geçersiz bölge {z}")
        if n.get("pool"):
            p = str(n["pool"]).split("-")
            sart(len(self.arayuzler(True)) == 1, "nat.pool birden çok internet hattıyla kullanılamaz")
            sart(len(p) <= 2 and int(adres4(p[0], "nat.pool")) <= int(adres4(p[-1], "nat.pool")), "nat.pool geçersiz")
        adlar = set()
        for p in liste(n.get("port_forwards")):
            anahtar(p, ("name", "external_ip", "service", "to", "to_port", "source"), "nat.port_forwards")
            sart(eslesir(AD, p.get("name")) and p["name"] not in adlar, f"port yönlendirme adı geçersiz ya da tekrar: {p.get('name')}")
            adlar.add(p["name"])
            sv = self.servisler(p.get("service"), p["name"])
            sart(sv and all(x[0] in ("tcp", "udp") for x in sv), f"{p['name']}: tcp/udp servisi gerekli")
            adres4(p.get("to"), p["name"])
            if p.get("external_ip"):
                adres4(p["external_ip"], p["name"])
            if p.get("to_port"):
                tam(p["to_port"], 1, 65535, p["name"])
                sart(all(a == b for _, a, b in sv), f"{p['name']}: to_port yalnız tek portlarla kullanılır")
            self.aglar(p.get("source", "any"), p["name"])
        for s in liste(n.get("static")):
            anahtar(s, ("external_ip", "internal_ip"), "nat.static")
            adres4(s.get("external_ip"), "nat.static"), adres4(s.get("internal_ip"), "nat.static")

    def _yonlendirme_denetle(self):
        r = self.c["routing"]
        anahtar(r, ("static", "ospf", "bgp"), "routing")
        for s in liste(r.get("static")):
            anahtar(s, ("network", "via", "metric"), "routing.static")
            ag4(s.get("network"), "routing.static")
            sart(self.agin_arayuzu(adres4(s.get("via"), "routing.static")), f"routing.static: {s['via']} hiçbir arayüzün ağında değil")
            if "metric" in s:
                tam(s["metric"], 1, 9999, "routing.static")
        o = r.get("ospf") or {}
        anahtar(o, ("router_id", "networks", "passive", "key"), "routing.ospf")
        if o:
            adres4(o.get("router_id"), "ospf.router_id")
            sart(isinstance(o.get("networks"), dict) and o["networks"], "ospf.networks 'ağ: alan' eşlemesi olmalı")
            for k, a in o["networks"].items():
                ag4(k, "ospf"), tam(a, 0, 4294967295, "ospf alanı")
            for p in liste(o.get("passive")):
                sart(p in [i["name"] for i in self.arayuzler()], f"ospf.passive: arayüz yok: {p}")
            sart(re.fullmatch(r"[A-Za-z0-9_.-]{8,16}", str(o.get("key", ""))), "ospf.key zorunlu: 8-16 harf/rakam (komşu doğrulama)")
        b = r.get("bgp") or {}
        anahtar(b, ("asn", "router_id", "neighbors", "networks"), "routing.bgp")
        if b:
            tam(b.get("asn"), 1, 4294967295, "bgp.asn")
            adres4(b.get("router_id"), "bgp.router_id")
            for k in liste(b.get("networks")):
                ag4(k, "bgp.networks")
            for k in liste(b.get("neighbors")):
                anahtar(k, ("ip", "asn", "password", "accept"), "bgp.neighbors")
                adres4(k.get("ip"), "bgp"), tam(k.get("asn"), 1, 4294967295, "bgp")
                sart(liste(k.get("accept")), f"bgp komşusu {k['ip']}: accept listesi zorunlu (alınacak ağlar)")
                for q in liste(k["accept"]):
                    ag4(q, "bgp.accept")
                sart("password" not in k or eslesir(GIZLI, k["password"]), "bgp.password en az 12 karakter olmalı")

    def _vpn_denetle(self):
        v = self.c["vpn"]
        anahtar(v, ("sites", "remote_access"), "vpn")
        for s in liste(v.get("sites")):
            anahtar(s, ("name", "local_id", "remote", "remote_id", "psk", "local_networks", "remote_networks"), "vpn.sites")
            yer = f"vpn {s.get('name')}"
            sart(eslesir(AD, s.get("name")), f"{yer}: ad geçersiz")
            sart(eslesir(ALAN, str(s.get("remote"))), f"{yer}: remote geçersiz")
            for k in ("local_id", "remote_id"):
                sart(eslesir(ALAN, str(s.get(k))), f"{yer}: {k} geçersiz")
            sart(eslesir(GIZLI, s.get("psk")) and len(s["psk"]) >= 20, f"{yer}: psk en az 20 karakter olmalı (boşluk, tırnak yok)")
            for k in ("local_networks", "remote_networks"):
                sart(liste(s.get(k)), f"{yer}: {k} gerekli")
                for q in s[k]:
                    ag4(q, yer)
        r = v.get("remote_access") or {}
        anahtar(r, ("enabled", "pool", "port", "routes", "max_clients", "radius"), "vpn.remote_access")
        if r.get("enabled"):
            ag4(r.get("pool"), "vpn.pool"), tam(r.get("port", 443), 1, 65535, "vpn.port"), tam(r.get("max_clients", 500), 1, 10000, "vpn.max_clients")
            for q in liste(r.get("routes")):
                ag4(q, "vpn.routes")
        if liste(v.get("sites")) or r.get("enabled"):
            sart("vpn" in self.c["zones"], "VPN için zones altında 'vpn' bölgesi olmalı")

    def _diger_denetle(self):
        c = self.c
        i = c["ips"]
        anahtar(i, ("enabled", "queues", "fail_open", "block_domains", "block_protocols"), "ips")
        tam(i.get("queues", 4), 1, 64, "ips.queues")
        d = c["dns_filter"]
        anahtar(d, ("forwarders", "blocked", "allowed", "feeds", "internal"), "dns_filter")
        for k, v in (d.get("internal") or {}).items():
            sart(eslesir(ALAN, str(k)) and liste(v), f"dns_filter.internal geçersiz: {k}")
            for q in liste(v):
                adres4(q, "dns_filter.internal")
        for k in liste(i.get("block_domains")) + liste(d.get("blocked")) + liste(d.get("allowed")):
            sart(eslesir(ALAN, str(k)), f"alan adı geçersiz: {k}")
        for k in liste(i.get("block_protocols")):
            sart(re.fullmatch(r"[a-z0-9-]{2,24}", str(k)), f"ips.block_protocols geçersiz: {k}")
        for f in liste(d.get("forwarders")):
            anahtar(f, ("ip", "tls_name"), "dns_filter.forwarders")
            adres4(f.get("ip"), "dns_filter")
            sart("tls_name" not in f or eslesir(ALAN, f["tls_name"]), "dns_filter.tls_name geçersiz")
        t = c["threat"]
        anahtar(t, ("feeds", "syn_per_second", "max_connections_per_host", "ssh_per_minute"), "threat")
        for u in liste(d.get("feeds")) + liste(t.get("feeds")):
            sart(re.fullmatch(r"https://[A-Za-z0-9.-]+/[A-Za-z0-9._~/?&=%-]*", str(u)), f"akış adresi https olmalı: {u}")
        for k, v in (("syn_per_second", 200), ("max_connections_per_host", 3000), ("ssh_per_minute", 10)):
            tam(t.get(k, v), 1, 1000000, f"threat.{k}")
        q = c["qos"]
        anahtar(q, ("interface", "download_mbit", "upload_mbit"), "qos")
        if q:
            sart(q.get("interface") in [i["name"] for i in self.arayuzler(True)], "qos.interface dış arayüz olmalı")
            tam(q.get("download_mbit"), 1, 100000, "qos"), tam(q.get("upload_mbit"), 1, 100000, "qos")
        g = c["logging"]
        anahtar(g, ("remote_syslog", "netflow_collector", "retention_days", "timestamp_url", "timestamp"), "logging")
        tam(g.get("retention_days", 730), 1, 3650, "logging.retention_days")
        for k in ("remote_syslog", "netflow_collector"):
            if g.get(k):
                a, _, p = str(g[k]).partition(":")
                adres4(a, f"logging.{k}")
                sart(p.isdigit() and 0 < int(p) < 65536, f"logging.{k} 'ip:port' olmalı")
        sart(not g.get("timestamp_url") or re.fullmatch(r"https?://[A-Za-z0-9.:-]+(/[A-Za-z0-9._/-]*)?", str(g["timestamp_url"])), "logging.timestamp_url geçersiz")
        z = g.get("timestamp") or {}
        anahtar(z, ("enabled", "provider", "url", "username", "auth"), "logging.timestamp")
        if z:
            sart(z.get("provider") in ("kamusm", "rfc3161"), "logging.timestamp.provider kamusm ya da rfc3161 olmalı")
            sart("url" not in z or re.fullmatch(r"https?://[A-Za-z0-9.-]+(:\d{1,5})?(/[A-Za-z0-9._/-]*)?", str(z["url"])), "logging.timestamp.url geçersiz")
            if z["provider"] == "kamusm":
                sart("auth" not in z, "logging.timestamp.auth Kamu SM ile kullanılmaz")
                sart(re.fullmatch(r"\d{1,12}", str(z.get("username", ""))), "logging.timestamp.username Kamu SM müşteri numarası olmalı")
            else:
                sart(z.get("url"), "logging.timestamp.url gerekli")
                sart(z.get("auth", "none") in ("none", "basic", "cert"), "logging.timestamp.auth none, basic ya da cert olmalı")
                if z.get("auth") == "basic":
                    sart(str(z["url"]).startswith("https://"), "logging.timestamp: parola yalnız https adresine gönderilir")
                    sart(re.fullmatch(r"[A-Za-z0-9._@+-]{1,64}", str(z.get("username", ""))), "logging.timestamp.username geçersiz")
        h = c["ha"]
        anahtar(h, ("enabled", "role", "interface", "peer", "password", "vips"), "ha")
        if h.get("enabled"):
            sart(h.get("role") in ("primary", "backup"), "ha.role primary ya da backup olmalı")
            ad = {i["name"]: i for i in self.arayuzler()}
            sart(h.get("interface") in ad and ad[h["interface"]]["address"] != "dhcp", "ha.interface sabit adresli bir arayüz olmalı")
            sart(adres4(h.get("peer"), "ha.peer") in arayuz4(ad[h["interface"]]["address"], "ha").network, "ha.peer eşleme ağında değil")
            sart(re.fullmatch(r"[A-Za-z0-9]{8}", str(h.get("password"))), "ha.password tam 8 harf/rakam olmalı")
            sart(isinstance(h.get("vips"), dict) and h["vips"], "ha.vips gerekli")
            for k, v in h["vips"].items():
                sart(k in ad, f"ha.vips: arayüz yok: {k}")
                arayuz4(v, "ha.vips")

        self._kullanici_denetle()

    def _kullanici_denetle(self):
        u, a = self.c["users"], self.c["alerts"]
        anahtar(u, ("enabled", "login_zones", "exempt", "session_hours", "portal_name", "portal_ip", "directory", "agents", "monitoring", "warning"), "users")
        for z in liste(u.get("login_zones")):
            sart(z in self.c["zones"] and not self.dis_mi(z), f"users.login_zones: geçersiz bölge {z}")
        tam(u.get("session_hours", 9), 1, 168, "users.session_hours")
        sart(eslesir(AD, u.get("portal_name", "giris")), "users.portal_name geçersiz")
        p = adres4(u.get("portal_ip", PORTAL_IP), "users.portal_ip")
        for i in self.arayuzler():
            sart(i["address"] == "dhcp" or p not in ip.IPv4Interface(i["address"]).network, "users.portal_ip hiçbir ağın içinde olmamalı")
        if liste(u.get("exempt")):
            self.aglar(u["exempt"], "users.exempt")
        for q in liste(u.get("agents")):
            adres4(q, "users.agents")
        d = u.get("directory") or {}
        anahtar(d, ("type", "servers", "base", "bind_user", "security"), "users.directory")
        if d:
            sart(d.get("type") in ("ad", "ldap"), "users.directory.type ad ya da ldap olmalı")
            sart(liste(d.get("servers")) and all(eslesir(ALAN, str(q)) for q in liste(d["servers"])), "users.directory.servers geçersiz")
            sart(re.fullmatch(r"[A-Za-z]+=[^,\n]+(,[A-Za-z]+=[^,\n]+)*", str(d.get("base"))), "users.directory.base geçersiz (örnek DC=kurum,DC=lan)")
            sart(re.fullmatch(r"[^\n]{1,200}", str(d.get("bind_user", ""))), "users.directory.bind_user gerekli")
            sart(d.get("security", "ldaps") in ("ldaps", "starttls"), "users.directory.security ldaps ya da starttls olmalı (şifresiz bağlantı desteklenmez)")
        z = u.get("monitoring") or {}
        anahtar(z, ("enabled", "retention_days"), "users.monitoring")
        tam(z.get("retention_days", 90), 1, 730, "users.monitoring.retention_days")
        w = u.get("warning") or {}
        anahtar(w, ("enabled", "title", "message", "contact"), "users.warning")
        for k in ("title", "message", "contact"):
            sart(isinstance(w.get(k, ""), str) and len(w.get(k, "")) <= 1000, f"users.warning.{k} en çok 1000 karakter olmalı")
        anahtar(a, ("email", "sms", "events", "cooldown_minutes"), "alerts")
        tam(a.get("cooldown_minutes", 30), 1, 1440, "alerts.cooldown_minutes")
        m = a.get("email") or {}
        anahtar(m, ("server", "port", "security", "username", "from", "to"), "alerts.email")
        if m:
            sart(eslesir(ALAN, str(m.get("server"))), "alerts.email.server geçersiz")
            tam(m.get("port", 587), 1, 65535, "alerts.email.port")
            sart(m.get("security", "starttls") in ("starttls", "ssl", "none"), "alerts.email.security starttls, ssl ya da none olmalı")
            sart(not (m.get("security") == "none" and m.get("username")), "alerts.email: parola şifresiz bağlantıda kullanılamaz")
            sart(re.fullmatch(r"[^\s\"\\]{0,200}", str(m.get("username", ""))), "alerts.email.username geçersiz")
            sart(liste(m.get("to")) and all(eslesir(EPOSTA, q) for q in [m.get("from")] + liste(m["to"])), "alerts.email from/to geçersiz")
        s = a.get("sms") or {}
        anahtar(s, ("provider", "username", "header", "url", "to"), "alerts.sms")
        if s:
            sart(s.get("provider") in ("netgsm", "http"), "alerts.sms.provider netgsm ya da http olmalı")
            sart(liste(s.get("to")) and all(TELEFON.match(str(q)) for q in liste(s["to"])), "alerts.sms.to telefon numarası olmalı (tırnak içinde)")
            if s["provider"] == "netgsm":
                sart(re.fullmatch(r"[\w.@-]{3,40}", str(s.get("username", ""))) and re.fullmatch(r"[\w .-]{3,20}", str(s.get("header", ""))), "alerts.sms: username ve onaylı header gerekli")
            else:
                sart(re.fullmatch(r"https://[A-Za-z0-9.:-]+/[^\s\"\\]*", str(s.get("url", ""))) and "{telefon}" in s["url"] and "{mesaj}" in s["url"], "alerts.sms.url https olmalı; {telefon} ve {mesaj} içermeli")
        v = a.get("events") or {}
        anahtar(v, OLAYLAR, "alerts.events")
        for k, q in v.items():
            sart(all(x in KANALLAR for x in liste(q)), f"alerts.events.{k}: panel, email, sms olabilir")

    def portal(self):
        """Giriş ya da uyarı sayfası gerekiyorsa portal adresi"""
        u = self.c["users"]
        return str(u.get("portal_ip", PORTAL_IP)) if u.get("enabled") or (u.get("warning") or {}).get("enabled") else None

    def portal_adi(self):
        return f"{self.c['users'].get('portal_name', 'giris')}.{self.c['system'].get('domain', 'yerel.lan')}"

    def kimlikler(self):
        """Kurallarda adı geçen (kullanıcılar, gruplar), küçük harfle"""
        t = [{str(x).lower() for r in self.c["rules"] if not r.get("disabled") for x in liste(r.get(k))} for k in ("users", "groups")]
        return sorted(t[0]), sorted(t[1])

    def agin_arayuzu(self, adr):
        for i in self.arayuzler():
            if i["address"] != "dhcp" and adr in ip.IPv4Interface(i["address"]).network:
                return i
        return None

    # ---- packet-tracer
    def hedef_bolge(self, adr):
        for i in self.arayuzler():
            if i["address"] != "dhcp" and adr in ip.IPv4Interface(i["address"]).network:
                return i["zone"]
        for s in liste(self.c["vpn"].get("sites")):
            if any(adr in ip.IPv4Network(n) for n in s["remote_networks"]):
                return "vpn"
        r = self.c["vpn"].get("remote_access") or {}
        if r.get("enabled") and adr in ip.IPv4Network(r["pool"]):
            return "vpn"
        uyan = [s for s in liste(self.c["routing"].get("static")) if adr in ip.IPv4Network(s["network"])]
        if uyan:
            s = max(uyan, key=lambda s: ip.IPv4Network(s["network"]).prefixlen)
            return self.agin_arayuzu(ip.IPv4Address(s["via"]))["zone"]
        return next(z for z in self.c["zones"] if self.dis_mi(z))

    def izle(self, kaynak_bolge, proto, src, dst, port=0, an=None, kullanici=None, gruplar=()):
        """(karar, adımlar). Kural sırasını nftables ile aynı biçimde değerlendirir."""
        sart(kaynak_bolge in self.c["zones"], f"tanımsız bölge: {kaynak_bolge}")
        s, d = adres4(src, "kaynak"), adres4(dst, "hedef")
        adim = [f"1 GİRİŞ     bölge={kaynak_bolge} {proto} {s} -> {d}:{port}"]
        icinde = lambda x, a: a is None or any(p <= int(x) <= q for p, q in a)
        servis = lambda sv, pt: sv is None or any(p == proto and (p not in ("tcp", "udp") or a <= pt <= b) for p, a, b in sv)
        yerel = [ip.IPv4Interface(i["address"]).ip for i in self.arayuzler() if i["address"] != "dhcp"]
        for p in liste(self.c["nat"].get("port_forwards")):
            dis_ip = ip.IPv4Address(p["external_ip"]) if p.get("external_ip") else None
            uyar = d == dis_ip if dis_ip else (self.dis_mi(kaynak_bolge) and d in yerel)
            if uyar and servis(self.servisler(p["service"], ""), port) and icinde(s, self.aglar(p.get("source", "any"), "")):
                adim += [f"2 UN-NAT    {d}:{port} -> {p['to']}:{p.get('to_port') or port}  (yönlendirme {p['name']})", "3 KARAR     İZİN (port yönlendirme)"]
                return "permit", adim
        for t in liste(self.c["nat"].get("static")):
            if d == ip.IPv4Address(t["external_ip"]):
                adim.append(f"2 UN-NAT    {d} -> {t['internal_ip']} (statik)")
                d = ip.IPv4Address(t["internal_ip"])
        if d in yerel:
            acik = any(servis([port_coz(q, "") for q in liste(YEREL[v])], port) for v in liste(self.c["zones"][kaynak_bolge].get("services")))
            adim.append(f"3 KARAR     {'İZİN' if acik else 'RET'} (duvarın kendisine erişim)")
            return ("permit" if acik else "deny"), adim
        hz = self.hedef_bolge(d)
        adim.append(f"2 YÖNLENDİR hedef bölge={hz}")
        u = self.c["users"]
        if u.get("enabled") and kaynak_bolge in liste(u.get("login_zones")) and self.dis_mi(hz) and not kullanici and not (liste(u.get("exempt")) and icinde(s, self.aglar(u["exempt"], ""))):
            adim.append("3 KİMLİK    giriş yapılmamış -> giriş sayfasına yönlendirilir")
            return "deny", adim
        for r in self.c["rules"]:
            if r.get("disabled"):
                continue
            if not all("any" in liste(r.get(k, "any")) or z in liste(r[k]) for k, z in (("from", kaynak_bolge), ("to", hz))):
                continue
            if not (icinde(s, self.aglar(r.get("source", "any"), "")) and icinde(d, self.aglar(r.get("destination", "any"), "")) and servis(self.servisler(r.get("service", "any"), ""), port)):
                continue
            if r.get("users") or r.get("groups"):
                ad = {str(x).lower() for x in liste(r.get("users"))}, {str(x).lower() for x in liste(r.get("groups"))}
                if not ((kullanici or "").lower() in ad[0] or ad[1] & {g.lower() for g in gruplar}):
                    adim.append(f"  kural {r['id']} başka kullanıcılar için, atlandı")
                    continue
            z = r.get("schedule")
            if z and an:
                if (z.get("days") and GUNLER[an.weekday()] not in liste(z["days"])) or ("start" in z and not z["start"] <= an.strftime("%H:%M") < z["end"]):
                    adim.append(f"  kural {r['id']} zaman dışı, atlandı")
                    continue
            adim.append(f"3 ACL       kural {r['id']} {r.get('name', '')} -> {r['action']}")
            if r["action"] == "permit":
                if kaynak_bolge in liste(self.c["nat"].get("masquerade")) and self.dis_mi(hz):
                    adim.append("4 NAT       kaynak adresi dış adrese çevrilir")
                if self.c["ips"].get("enabled"):
                    adim.append("5 IPS       Suricata denetiminden geçer")
            return r["action"], adim
        adim.append("3 ACL       eşleşen kural yok -> RET (örtük deny)")
        return "deny", adim
