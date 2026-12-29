"""Kullanıcı giriş ve uyarı sayfası. Yetkisiz bir hesapla çalışır; her işi yerel soketten izci'ye sorar."""
import html
import http.server
import json
import os
import pathlib
import socket
import ssl
import tempfile
import threading
import time
import urllib.parse

SOKET = "/run/bozkurt/izci.sock"
_onb, _kilit = {}, threading.Lock()

STIL = """:root{--z:#0b1424;--k:#16243a;--y:#eef3f9;--s:#b4c4d8;--v:#f2a516}*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:linear-gradient(#070b14,#12233b 60%,#2a4566) fixed;color:var(--y);font:17px/1.55 system-ui,sans-serif}
main{width:100%;max-width:560px;background:var(--k);border:1px solid #2c405c;border-radius:12px;padding:32px;text-align:center}
main.uyari{border:3px solid #ff5a4d}h1{font-size:26px;line-height:1.25;margin:12px 0}p{margin:12px 0}.s{color:var(--s);font-size:15px}
.unlem{font-size:96px;line-height:1;font-weight:800;color:#ff5a4d;animation:yan 1.2s steps(1) infinite}@keyframes yan{50%{opacity:.12}}
@media(prefers-reduced-motion:reduce){.unlem{animation:none}}
dl{display:grid;grid-template-columns:auto 1fr;gap:6px 16px;text-align:left;background:#0f1b2d;border-radius:8px;padding:14px 18px;margin:18px 0}dt{color:var(--s)}dd{margin:0;overflow-wrap:anywhere}
label{display:block;text-align:left;margin:14px 0 4px}input{width:100%;padding:12px;font:inherit;border-radius:8px;border:1px solid #4a6282;background:#0f1b2d;color:var(--y)}
button{width:100%;margin-top:20px;padding:13px;font:inherit;font-weight:700;border:0;border-radius:8px;background:var(--v);color:#1a1204;cursor:pointer}
:focus-visible{outline:3px solid #7db3f2;outline-offset:2px}.hata{color:#ffb0a8;font-weight:600}a{color:#9cc6ff}"""


def iste(is_, **arg):
    with socket.socket(socket.AF_UNIX) as s:
        s.settimeout(40)
        s.connect(SOKET)
        s.sendall(json.dumps({"is": is_, "arg": arg}).encode() + b"\n")
        with s.makefile() as f:
            return json.loads(f.readline())


def sayfa(baslik, govde, sinif=""):
    return f'<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{html.escape(baslik)}</title><style>{STIL}</style></head><body><main class="{sinif}">{govde}</main></body></html>'


def uyari_sayfasi(d, ad, ip):
    u, e = d["uyari"], html.escape
    kim = d["kullanici"] or "Tanınmayan kullanıcı"
    return sayfa(u["title"], f'<div class="unlem" role="img" aria-label="Uyarı">!</div><h1>{e(u["title"])}</h1><p>{e(u["message"])}</p>'
                 f'<dl><dt>Kullanıcı</dt><dd>{e(kim)}</dd><dt>Cihaz adresi</dt><dd>{e(ip)}</dd><dt>Adres</dt><dd>{e(ad)}</dd><dt>Zaman</dt><dd>{time.strftime("%d.%m.%Y %H:%M:%S")}</dd></dl>'
                 f'<form method="post" action="/onayla"><button>Okudum, anladım</button></form><p class="s">{e(u["contact"])}</p>', "uyari")


class Istek(http.server.BaseHTTPRequestHandler):
    protocol_version, server_version, sys_version, timeout = "HTTP/1.1", "Bozkurt", "", 30

    def setup(self):
        if isinstance(self.request, ssl.SSLSocket):
            self.request.settimeout(10)
            self.request.do_handshake()        # bağlantının kendi iş parçacığında; yavaş istemci diğerlerini bekletmez
        super().setup()

    def log_message(self, *a):
        pass

    def ver(self, govde, kod=200, tur="text/html; charset=utf-8", **bas):
        b = govde if isinstance(govde, bytes) else govde.encode()
        self.send_response(kod)
        for k, v in {"Content-Type": tur, "Content-Length": str(len(b)), "Cache-Control": "no-store", "Connection": "close", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY",
                     "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'", "Referrer-Policy": "no-referrer", **{k.replace("_", "-"): v for k, v in bas.items()}}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(b)
        self.close_connection = True

    def hazirla(self):
        self.ip = self.client_address[0]
        self.ad = (self.headers.get("Host") or "").split(":")[0].lower()[:253]
        self.d = iste("durum", ip=self.ip, ad=self.ad)
        self.tls = isinstance(self.request, ssl.SSLSocket)
        self.yol = urllib.parse.urlsplit(self.path).path

    def giris_sayfasi(self, hata=""):
        h = f'<p class="hata" role="alert">{html.escape(hata)}</p>' if hata else ""
        self.ver(sayfa("Ağ girişi", f'<h1>İnternet için giriş yapın</h1><p class="s">Kurum kullanıcı adınızı ve parolanızı yazın.</p>{h}<form method="post" action="/giris"><label for="ad">Kullanıcı adı</label>'
                 '<input id="ad" name="ad" autocomplete="username" autocapitalize="none" required autofocus><label for="p">Parola</label><input id="p" name="parola" type="password" autocomplete="current-password" required><button>Giriş yap</button></form>'
                 '<p class="s">Kurum ağındaki internet kullanımı kayıt altına alınır.</p>'), 401 if hata else 200)

    def do_GET(self):
        self.hazirla()
        d, p = self.d, f"https://{self.d['portal']}"
        if self.ad == d["portal"].lower():
            if self.yol == "/kok.crt":
                return self.ver(iste("ca")["pem"], tur="application/x-x509-ca-cert", Content_Disposition='attachment; filename="bozkurt-uyari-ca.crt"')
            if self.yol == "/api/uyari":
                return self.ver(json.dumps(iste("uyari", ip=self.ip), ensure_ascii=False), tur="application/json; charset=utf-8")
            if not self.tls:                    # parola şifresiz bağlantıda istenmez
                return self.ver("", 302, Location=p + "/")
            if d["kullanici"]:
                return self.ver(sayfa("Oturum açık", f'<h1>Oturumunuz açık</h1><p>{html.escape(d["kullanici"])} olarak bağlandınız. Bu sayfayı kapatabilirsiniz.</p><form method="post" action="/cikis"><button>Çıkış yap</button></form>'))
            return self.giris_sayfasi()
        if d["yasak"]:
            if self.headers.get("Sec-Fetch-Dest", "document" if "text/html" in self.headers.get("Accept", "") else "") in ("document", "iframe") and self.headers.get("Sec-Fetch-Dest") != "iframe":
                iste("ziyaret", ip=self.ip, ad=self.ad)
                return self.ver(uyari_sayfasi(d, self.ad, self.ip), 403)
            return self.ver("", 403)           # sayfaya gömülü içerik: ihlal sayılmaz
        if d["giris"] and not d["kullanici"]:
            return self.ver("", 302, Location=p + "/")
        self.ver(sayfa("Bozkurt", "<h1>Bu adres kullanılamıyor</h1>"), 404)

    do_HEAD = do_GET

    def do_POST(self):
        self.hazirla()
        n = int(self.headers.get("Content-Length") or 0)
        if not 0 <= n <= 200_000:
            return self.ver("", 413)
        g = self.rfile.read(n)
        k = self.headers.get("Origin")
        if k and k != "null" and urllib.parse.urlsplit(k).hostname != self.ad:
            return self.ver("", 403)
        if self.yol == "/onayla":
            iste("onayla", ip=self.ip)
            return self.ver(sayfa("Teşekkürler", "<h1>Onayınız kaydedildi</h1><p>Bu sayfayı kapatabilirsiniz.</p>"))
        if self.ad != self.d["portal"].lower() or not self.tls:
            return self.ver("", 403)
        if self.yol == "/api/oturum":
            try:
                y = iste("ajan", ip=self.ip, anahtar=self.headers.get("X-Bozkurt-Anahtar", ""), olaylar=json.loads(g))
            except (ValueError, TypeError):
                return self.ver("", 400)
            return self.ver(json.dumps(y), 403 if "hata" in y else 200, "application/json")
        if self.yol == "/cikis":
            iste("cikis", ip=self.ip)
            return self.ver("", 303, Location="/")
        if self.yol == "/giris":
            f = urllib.parse.parse_qs(g.decode("utf-8", "replace"))
            y = iste("giris", ip=self.ip, ad=f.get("ad", [""])[0], parola=f.get("parola", [""])[0])
            return self.giris_sayfasi(y["hata"]) if "hata" in y else self.ver("", 303, Location="/")
        self.ver("", 404)


def baglam(ad):
    """Ad için TLS bağlamı; yasaklı site ya da portal değilse portalın sertifikası"""
    with _kilit:
        e = _onb.get(ad)
    if e and time.time() - e[0] < 86400:
        return e[1]
    y = iste("sertifika", ad=ad)
    if "pem" not in y:
        return None
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.minimum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.NamedTemporaryFile("w", suffix=".pem", dir=os.environ.get("RUNTIME_DIRECTORY")) as f:
        f.write(y["pem"])
        f.flush()
        c.load_cert_chain(f.name)
    with _kilit:
        if len(_onb) > 1000:
            _onb.clear()
        _onb[ad] = (time.time(), c)
    return c


class Sunucu(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 512
    tls = None

    def get_request(self):
        s, a = super().get_request()
        return (self.tls.wrap_socket(s, server_side=True, do_handshake_on_connect=False) if self.tls else s), a

    def handle_error(self, request, client_address):
        pass          # yarım kalan bağlantılar, tanınmayan sertifika uyarıları


def main():
    for _ in range(60):
        try:
            portal = iste("durum", ip="127.0.0.1")["portal"]
            break
        except OSError:
            time.sleep(1)
    ozel = pathlib.Path(os.environ.get("CREDENTIALS_DIRECTORY", "/yok"), "portal.pem")
    ana = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    if ozel.exists() and ozel.stat().st_size:
        ana.minimum_version = ssl.TLSVersion.TLSv1_2
        ana.load_cert_chain(str(ozel))
    else:
        ana, ozel = baglam(portal), None

    def sni(sok, ad, _):
        if ad and not (ozel and ad.lower() == portal.lower()):
            c = baglam(ad.lower())
            if c:
                sok.context = c
    ana.sni_callback = sni
    h, s = Sunucu(("0.0.0.0", 8080), Istek), Sunucu(("0.0.0.0", 8443), Istek)
    s.tls = ana
    threading.Thread(target=h.serve_forever, daemon=True).start()
    s.serve_forever()


if __name__ == "__main__":
    main()
