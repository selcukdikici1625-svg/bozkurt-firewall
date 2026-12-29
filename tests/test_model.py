#!/usr/bin/env python3
"""Hızlı testler: python3 tests/test_model.py (yalnız python3-yaml ister)"""
import datetime, pathlib, sys, unittest
K = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(K / "src"))
from bozkurt import akis, model, render


def tam():
    return model.oku((K / "tests/tam.yaml").read_text())


class Test(unittest.TestCase):
    def reddet(self, f, parca):
        c = tam(); f(c)
        with self.assertRaises(model.Hata) as e:
            model.Model(c)
        self.assertIn(parca, str(e.exception))

    def test_uretim(self):
        d = render.hepsi(model.Model(tam()))
        n = d["/etc/bozkurt/uretilen/bozkurt.nft"][0]
        self.assertIn("queue flags bypass,fanout to 0-1", n)
        self.assertIn("snat ip to 203.0.113.3-203.0.113.5 persistent", n)
        self.assertEqual(d["/etc/swanctl/conf.d/bozkurt.conf"][1], 0o600)

    def test_guvensiz_ayar_reddedilir(self):
        self.reddet(lambda c: c["zones"]["dis"].update(services=["ssh"]), "dış bölgeye")
        self.reddet(lambda c: c["zones"]["yonetim"].update(services=["dns"]), "dışarıda bırakırsınız")
        self.reddet(lambda c: c["vpn"]["sites"][0].update(psk="kisa"), "psk")
        self.reddet(lambda c: c["routing"]["bgp"]["neighbors"][0].pop("accept"), "accept")

    def test_enjeksiyon(self):
        self.reddet(lambda c: c["system"].update(domain='a"\ninclude: /etc/shadow'), "domain")
        self.reddet(lambda c: c["rules"][0].update(name='x" accept'), "name")
        self.reddet(lambda c: c["interfaces"][0].update(device='eth0" accept #'), "device")
        self.reddet(lambda c: c["dns_filter"].update(blocked=["a.com\n"]), "alan adı")
        self.reddet(lambda c: c["threat"].update(feeds=["http://x.com/a"]), "https")

    def test_dongulu_nesne(self):
        self.reddet(lambda c: c["objects"]["networks"].update(a="b", b="a"), "birbirini")

    def test_zamanli_kural(self):
        m = model.Model(tam())
        t = lambda *a: m.izle("personel", "tcp", "10.10.0.50", "198.51.100.9", 443, datetime.datetime(*a))[0]
        self.assertEqual(t(2026, 12, 28, 10, 0), "permit")   # pazartesi 10:00
        self.assertEqual(t(2026, 12, 28, 20, 0), "deny")
        self.assertEqual(t(2026, 12, 29, 10, 0), "deny")     # salı

    def test_zehirli_liste(self):
        a = akis.ip_ayikla("10.0.0.0/8\n0.0.0.0/0\n127.0.0.1\n192.168.1.1\n1.2.3.0/24 ; SBL1\n# not\n")
        self.assertEqual({str(x) for x in a}, {"1.2.3.0/24"})

    def test_alan_listesi(self):
        a, i = akis.alan_ayikla('kotu.example\nhttp://site.example/sayfa\n8.8.4.4\nx" include\n')
        self.assertEqual(a, {"kotu.example"})
        self.assertEqual({str(x) for x in i}, {"8.8.4.4/32"})


unittest.main()
