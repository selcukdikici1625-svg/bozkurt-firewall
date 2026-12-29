#!/usr/bin/env python3
"""Bozkurt görsellerini üretir (özgün vektör çizim). Gereken: rsvg-convert"""
import pathlib, random, subprocess
D = pathlib.Path(__file__).resolve().parent
FONT = "DejaVu Sans"

# Yüzün sağ yarısı: (renk, noktalar). Sol yarı aynalanır. Merkez x=0.
YARIM = [
 ("#1d2633", [(60,-60),(200,-70),(262,40),(228,34),(250,120),(208,112),(214,196),(168,176),(160,256),(112,226),(86,300),(40,262),(0,330),(0,0)]),   # yele
 ("#2f3b4b", [(60,-60),(186,-80),(236,30),(204,28),(222,104),(184,98),(186,168),(146,152),(134,214),(96,190),(40,240),(0,280),(0,0)]),
 ("#3b4859", [(26,-150),(128,-318),(196,-78),(120,-50)]),           # kulak dış
 ("#55657a", [(26,-150),(128,-318),(108,-150)]),
 ("#18202b", [(76,-146),(126,-266),(162,-104),(118,-92)]),          # kulak içi
 ("#2a3441", [(100,-140),(126,-266),(130,-98)]),
 ("#8796a9", [(0,-168),(26,-150),(48,-70),(0,-30)]),                # alın
 ("#6d7d92", [(26,-150),(76,-146),(104,-66),(48,-70)]),
 ("#56667b", [(76,-146),(118,-92),(196,-78),(150,-34),(104,-66)]),
 ("#a9b6c5", [(0,-30),(48,-70),(34,2),(0,24)]),
 ("#435164", [(48,-70),(104,-66),(150,-34),(126,-30),(34,2)]),      # kaş
 ("#73839a", [(150,-34),(196,-78),(214,16),(168,40),(128,6)]),      # yanak
 ("#94a3b5", [(128,6),(168,40),(176,92),(112,72),(78,32)]),
 ("#c3cdd8", [(78,32),(112,72),(176,92),(140,146),(84,122),(52,60)]),
 ("#dfe5ec", [(84,122),(140,146),(96,186),(56,160)]),
 ("#5d6d82", [(168,40),(214,16),(206,92),(176,92)]),
 ("#cbd4de", [(0,24),(34,2),(52,60),(38,112),(0,104)]),             # burun sırtı
 ("#e9edf2", [(34,2),(78,32),(52,60)]),
 ("#eef2f6", [(52,60),(84,122),(56,160),(38,112)]),
 ("#f7f9fb", [(38,112),(56,160),(30,178),(0,168),(0,150)]),
 ("#0c1118", [(0,100),(40,108),(34,134),(12,152),(0,154)]),         # burun
 ("#2c3848", [(6,106),(30,111),(20,119),(6,116)]),
 ("#141b25", [(0,150),(3,150),(4,176),(34,184),(64,166),(38,198),(0,192)]), # ağız
 ("#b4c0cd", [(0,192),(38,198),(26,226),(0,236)]),                  # çene
 ("#0c1118", [(34,8),(60,-20),(128,-30),(116,2),(78,20),(52,20)]),  # göz çukuru
 ("#f2a516", [(54,8),(74,-13),(112,-19),(102,0),(78,12)]),          # göz
 ("#ffd76a", [(62,2),(76,-11),(88,-14),(78,2)]),
]
def poly(c, pts, s=1):
    p = " ".join(f"{x*s},{y}" for x, y in pts)
    return f'<polygon points="{p}" fill="{c}" stroke="{c}" stroke-width="1.2" stroke-linejoin="round"/>'
def kurt():
    o = []
    for c, pts in YARIM:
        o += [poly(c, pts), poly(c, pts, -1)]
    for s in (1, -1):
        o.append(f'<circle cx="{82*s}" cy="-4" r="7.5" fill="#0c1118"/><circle cx="{82*s+3}" cy="-7" r="2.2" fill="#fff"/>')
    return "".join(o)
def svg(w, h, body, bg=""):
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}"><defs>'
      '<linearGradient id="g" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#070b14"/><stop offset=".6" stop-color="#12233b"/><stop offset="1" stop-color="#2a4566"/></linearGradient>'
      '<radialGradient id="ay"><stop offset="0" stop-color="#dfe9f5" stop-opacity=".55"/><stop offset=".55" stop-color="#8fb0d6" stop-opacity=".20"/><stop offset="1" stop-color="#8fb0d6" stop-opacity="0"/></radialGradient>'
      f'</defs>{bg}{body}</svg>')
def manzara(w, h, cx, cy, r):
    rnd = random.Random(1625)
    o = [f'<rect width="{w}" height="{h}" fill="url(#g)"/>']
    for _ in range(150):
        o.append(f'<circle cx="{rnd.uniform(0,w):.0f}" cy="{rnd.uniform(0,h*.6):.0f}" r="{rnd.choice([.7,1,1.6])}" fill="#fff" opacity="{rnd.uniform(.25,.9):.2f}"/>')
    o.append(f'<circle cx="{cx}" cy="{cy}" r="{r}" fill="url(#ay)"/>')
    for base, amp, col in ((.70,.13,"#1b3350"),(.80,.10,"#12243a"),(.90,.07,"#0a1524")):
        n = 11; pts = [(0,h)]
        for i in range(n*2+1):
            y = h*base - (h*amp*rnd.uniform(.55,1) if i % 2 else h*amp*rnd.uniform(0,.3))
            pts.append((w*i/(n*2), y))
        pts.append((w,h))
        o.append(f'<polygon points="{" ".join(f"{x:.0f},{y:.0f}" for x,y in pts)}" fill="{col}"/>')
    return "".join(o)
def yazi(x, y, s, t, c="#fff", a="middle", ls=0, w=700):
    return f'<text x="{x}" y="{y}" font-family="{FONT}" font-weight="{w}" font-size="{s}" fill="{c}" text-anchor="{a}" letter-spacing="{ls}">{t}</text>'
def kaydet(ad, w, h, s, png=True):
    p = D/f"{ad}.svg"; p.write_text(s)
    if png:
        subprocess.run(["rsvg-convert","-w",str(w),"-h",str(h),str(p),"-o",str(D/f"{ad}.png")],check=True)
        subprocess.run(["convert",str(D/f"{ad}.png"),"-interlace","none","-depth","8","-strip",
                        *(["-alpha","off"] if ad.startswith(("grub","banner")) else []),"PNG32:"+str(D/f"{ad}.png") if not ad.startswith(("grub","banner")) else "PNG24:"+str(D/f"{ad}.png")],check=True)
def yer(x, y, k): return f'<g transform="translate({x},{y}) scale({k})">{kurt()}</g>'

if __name__ == "__main__":
    kaydet("logo", 640, 700, svg(640,700,yer(320,345,1.02)))
    kaydet("plymouth-logo", 420, 460, svg(640,700,yer(320,345,1.02)))
    # GRUB menüsü solda durur; kurt sağda
    kaydet("grub", 1920, 1080, svg(1920,1080, yer(1420,470,1.12)+yazi(1420,925,72,"BOZKURT",ls=16)
        +yazi(1420,975,26,"GÜVENLİK DUVARI","#b9cbe0",ls=9,w=400), manzara(1920,1080,1420,430,520)))
    kaydet("banner", 1280, 460, svg(1280,460, yer(1010,232,.62)+yazi(80,220,76,"BOZKURT",a="start",ls=8)
        +yazi(83,270,25,"Debian tabanlı güvenlik duvarı","#d4e0ee","start",w=400)
        +yazi(83,310,19,"4000 kullanıcılı kurumlar için","#9fb6d0","start",w=400), manzara(1280,460,1010,220,330)))
    kaydet("yazi", 460, 90, svg(460,90, yazi(238,48,46,"BOZKURT",ls=12)+yazi(234,80,17,"GÜVENLİK DUVARI","#b9cbe0",ls=6,w=400)))
    kaydet("cubuk-zemin", 360, 6, svg(360,6,'<rect width="360" height="6" rx="3" fill="#24384f"/>'))
    kaydet("cubuk", 360, 6, svg(360,6,'<rect width="360" height="6" rx="3" fill="#f2a516"/>'))
    # Ağ yerleşimi
    def kutu(x, y, w, h, a, b, c="#fff", k="#c3cfdd", t="#17212e"):
        return (f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="8" fill="{c}" stroke="{k}" stroke-width="1.5"/>'
                + yazi(x+w/2, y+(h/2-4 if b else h/2+6), 17, a, t) + (yazi(x+w/2, y+h/2+18, 14, b, t, w=400) if b else ""))
    ag = [("Yönetim","10.99.0.0/24"),("Sunucular","VLAN 50, 10.50.0.0/24"),("Personel","VLAN 11-14, 10.10.0.0/20"),("Telefon","VLAN 20, 10.20.0.0/20"),("Misafir","VLAN 30, 10.30.0.0/21")]
    g = '<rect width="1200" height="520" fill="#f3f5f8"/>' + kutu(500,24,200,50,"İnternet","") + '<path d="M600 74V130" stroke="#5b6b7f" stroke-width="2"/>'
    g += '<rect x="330" y="130" width="540" height="150" rx="10" fill="#0f1d30"/>' + yer(415,208,.19) + yazi(500,190,26,"BOZKURT","#fff","start",ls=3)
    g += yazi(500,218,14,"Kurallar, NAT, IPS, VPN, yönlendirme","#b9cbe0","start",w=400) + yazi(500,240,14,"DNS süzme, DHCP, bant yönetimi, kayıt","#b9cbe0","start",w=400)
    g += kutu(960,165,200,80,"Yedek duvar","VRRP + oturum eşleme") + '<path d="M870 205H960" stroke="#5b6b7f" stroke-width="2" stroke-dasharray="6 5"/>'
    g += '<path d="M600 280V330M130 330H1070" stroke="#5b6b7f" stroke-width="2" fill="none"/>'
    for n, (a, b) in enumerate(ag):
        x = 25 + n*235; g += f'<path d="M{x+105} 330V370" stroke="#5b6b7f" stroke-width="2"/>' + kutu(x,370,210,86,a,b)
    g += yazi(600,498,15,"Ağlar arası geçiş varsayılan olarak kapalıdır; yalnız yazılı kurallar izin verir.","#5b6b7f",w=400)
    kaydet("topoloji", 1200, 520, svg(1200,520,g))
