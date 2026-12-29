#!/usr/bin/env python3
"""Zaman damgası testi: openssl ile yerel bir damga sunucusu kurar. Kamu SM kimliği de sunucu tarafında
çözülüp denetlenir. İnternete çıkmaz, kontör harcamaz. root, openssl, curl ve python3-cryptography ister."""
import base64
import hashlib
import http.server
import pathlib
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
K = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(K / "src"))
from bozkurt import damga, model, motor

T = pathlib.Path(tempfile.mkdtemp())
PAROLA = 'Deneme"Parola\\1'


def sh(*a):
    subprocess.run(a, check=True, capture_output=True, cwd=T)


(T / "o.cnf").write_text(f"""[req]
distinguished_name=dn
[dn]
[ca]
basicConstraints=critical,CA:true
keyUsage=critical,keyCertSign
[tsa]
extendedKeyUsage=critical,timeStamping
keyUsage=critical,digitalSignature
[tsaayar]
serial={T}/seri
signer_digest=sha256
default_policy=1.2.3.4
other_policies={damga.KAMUSM_POLITIKA}
digests=sha256
ess_cert_id_alg=sha256
""")
(T / "seri").write_text("01")
for ad in ("kok", "sahte"):
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{ad}.key", "-out", f"{ad}.crt", "-subj", f"/CN={ad}", "-days", "9", "-config", "o.cnf", "-extensions", "ca")
sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "tsa.key", "-out", "tsa.csr", "-subj", "/CN=TSA", "-config", "o.cnf")
sh("openssl", "x509", "-req", "-in", "tsa.csr", "-CA", "kok.crt", "-CAkey", "kok.key", "-CAcreateserial", "-out", "tsa.crt", "-days", "9", "-extfile", "o.cnf", "-extensions", "tsa")


class Sunucu(http.server.BaseHTTPRequestHandler):
    kip, sayi, eski = "normal", 0, b""

    def log_message(self, *a):
        pass

    def yanit(self, b, kod=200):
        self.send_response(kod)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        S = Sunucu
        S.sayi += 1
        g = self.rfile.read(int(self.headers["Content-Length"] or 0))
        if self.path == "/basic" and self.headers.get("Authorization") != "Basic " + base64.b64encode(("kul:" + PAROLA).encode()).decode():
            return self.yanit(b"yetkisiz", 401)
        if self.path == "/kamusm":
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
            no, tuz, tur, iv, sif = (x[1] for x in damga.ogeler(damga.ogeler(bytes.fromhex(self.headers["identity"]))[0][1]))
            anahtar = hashlib.pbkdf2_hmac("sha256", PAROLA.encode(), tuz, int.from_bytes(tur, "big"), 32)
            c = Cipher(algorithms.AES(anahtar), modes.CBC(iv)).decryptor()
            acik = c.update(sif) + c.finalize()
            acik = acik[:-acik[-1]]
            kredi = self.headers.get("credit_req")
            if kredi:
                beklenen = hashlib.sha1((kredi + self.headers["credit_req_time"]).encode()).digest()
            else:
                beklenen = damga.ogeler(damga.ogeler(damga.ogeler(g)[0][1])[1][1])[1][1]
            if int.from_bytes(no, "big") != 12345 or acik != beklenen:
                metin = damga.der(0x30, damga.der(0x0c, b"Account 12345 could not be authenticated"))
                return self.yanit(damga.der(0x30, damga.der(0x30, damga.tamsayi(2) + metin)))
            if kredi:
                return self.yanit(b"847")
        if S.kip == "bozuk":
            return self.yanit(b"<html>bakim</html>")
        if S.kip == "tekrar":
            return self.yanit(S.eski)
        (T / "q").write_bytes(g)
        sh("openssl", "ts", "-reply", "-queryfile", "q", "-signer", "tsa.crt", "-inkey", "tsa.key", "-config", "o.cnf", "-section", "tsaayar", "-out", "r")
        S.eski = (T / "r").read_bytes()
        self.yanit(S.eski)


srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sunucu)
threading.Thread(target=srv.serve_forever, daemon=True).start()
U = f"http://127.0.0.1:{srv.server_port}"


class Test(unittest.TestCase):
    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp())
        motor.VAR, motor.CALISAN = self.d / "var", self.d / "c.yaml"
        damga.KAYIT, damga.DURUM, damga.SIFRE, damga.KOK = self.d, self.d / "var/durum", self.d / "sifre", self.d / "kok.pem"
        shutil.copy(T / "kok.crt", damga.KOK)
        damga.SIFRE.write_text(PAROLA + "\n")
        self.zincir = self.d / "muhur.zincir"
        self.zincir.write_text("a b duvar.log-20270102.gz\n")
        self.asil = motor.calistir
        # Test makinesinde sistem kaydına yazılmaz, kurulu olmayan mühür betiği çağrılmaz
        motor.calistir = lambda *a, **k: (0, "") if a[0] == "logger" or "muhurle" in a[0] else self.asil(*a, **k)
        Sunucu.kip, Sunucu.sayi = "normal", 0
        self.kur(provider="rfc3161", url=U)

    def tearDown(self):
        motor.calistir = self.asil

    def kur(self, **t):
        motor.CALISAN.write_text(model.yaz({"logging": {"timestamp": {"enabled": True, **t}}}))

    def uzat(self):
        self.zincir.write_text(self.zincir.read_text() + "c d dhcp.log-20270103.gz\n")

    def test_alma_ve_dogrulama(self):
        self.assertIn("Damga alındı", damga.damgala())
        self.assertEqual(damga.damgala(), "Damgalanacak yeni kayıt yok")
        self.assertEqual(Sunucu.sayi, 1)
        self.assertTrue(damga.hepsini_dogrula()[0])
        self.uzat()
        self.assertTrue(damga.hepsini_dogrula()[0])                 # zincir uzayabilir
        self.zincir.write_text("x y duvar.log-20270102.gz\n")
        self.assertFalse(damga.hepsini_dogrula()[0])                # ama geçmişi değişemez

    def test_kurcalama(self):
        damga.damgala()
        p = damga.damgalilar()[0]
        y = p.with_suffix(".tsr").read_bytes()
        with self.assertRaises(model.Hata):
            damga.dogrula(p.read_bytes() + b"x", y)
        b = bytearray(y)
        b[-20] ^= 1
        with self.assertRaises(model.Hata):
            damga.dogrula(p.read_bytes(), bytes(b))

    def test_yanlis_kok(self):
        shutil.copy(T / "sahte.crt", damga.KOK)
        with self.assertRaisesRegex(model.Hata, "kök"):
            damga.damgala()
        self.assertEqual(damga.damgalilar(), [])
        self.assertIn("duruldu", damga.damgala())
        self.assertEqual(Sunucu.sayi, 1)                            # kontör boşa gitmesin

    def test_kok_yoksa_uyarir(self):
        damga.KOK.unlink()
        self.assertIn("kök sertifika tanımlı değil", damga.damgala())

    def test_eski_yanit_reddedilir(self):
        damga.damgala()
        self.uzat()
        Sunucu.kip = "tekrar"
        with self.assertRaisesRegex(model.Hata, "ait değil"):
            damga.damgala()

    def test_ariza_sonrasi_yeniden_dener(self):
        Sunucu.kip = "bozuk"
        with self.assertRaises(model.Hata):
            damga.damgala()
        self.assertTrue(damga.ozet()["hata"])
        Sunucu.kip = "normal"
        damga.damgala()
        self.assertIsNone(damga.ozet()["hata"])

    def test_kamusm(self):
        self.kur(provider="kamusm", url=U + "/kamusm", username=12345)
        self.assertIn("Kalan kontör: 847", damga.damgala())
        self.uzat()
        damga.SIFRE.write_text("yanlis-parola\n")
        with self.assertRaisesRegex(model.Hata, "could not be authenticated"):
            damga.damgala()

    def test_basic(self):
        self.kur(provider="rfc3161", url=U + "/basic", auth="basic", username="kul")
        damga.damgala()
        damga.SIFRE.write_text("yanlis\n")
        self.uzat()
        with self.assertRaisesRegex(model.Hata, "401"):
            damga.damgala()

    def test_ayar_denetimi(self):
        for t in ({"provider": "x"}, {"provider": "kamusm", "username": "ali"}, {"provider": "rfc3161"}, {"provider": "rfc3161", "url": 'http://a/"x'},
                  {"provider": "rfc3161", "url": "http://a.b/", "auth": "basic", "username": "u"}):
            c = model.oku((K / "tests/tam.yaml").read_text())
            c["logging"]["timestamp"] = t
            with self.assertRaises(model.Hata):
                model.Model(c)


unittest.main()
